"""Reads Zeek traffic reports from Kafka, sums what the DB sent to each peer in
10-second windows, and scores each window against that peer's own recent normal.

Score = distance from the median in robust standard deviations (median and MAD of
log bytes). Median and MAD barely move when a few extreme values get in, and the log
keeps "10x more than usual" meaning the same for small and large volumes.

Rules (the names are what Grafana shows):
  대량 유출        one window far above normal
  느린 유출        windows that keep being somewhat above normal (CUSUM, "buildup")
  나눠서 유출      the same two tests on all peers added together, when no single peer explains it
  낯선 접속        an address that is not in config/known_peers.toml
  시간 외 접속     a known address outside its allowed hours
  포트 스캔        many different ports tried
  로그인 반복 실패  many connections that end right after the password step (judged by size)
From the DB's own audit records (who, where, which table, how many rows; never the query or its values):
  계정 오용        an account used from an address or program that is not in config/known_accounts.toml
  낯선 조회        an account reading personal data in an amount it normally never does, even one row
  하루 합계 초과    the last 24 hours add up to clearly more than the same 24 hours of earlier weeks

A large volume that came at the same time in earlier weeks (a nightly backup) is recorded as expected,
not reported.
"""
import atexit
import json
import math
import os
import signal
import sys
import time
import tomllib
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from statistics import median

import psycopg
from psycopg import sql
from confluent_kafka import Consumer, KafkaError, KafkaException

DB_IP = os.environ["DB_IP"]
WINDOW_S = 10
HISTORY = 360            # normal windows to compare with (about 1 hour of steady traffic)
LAG = timedelta(minutes=10)  # compare with traffic at least this old, so a leak cannot shift its own yardstick
MIN_HISTORY = 30         # fewer than this: use all peers, then the fixed warm-up limit
SCORE_LIMIT = 6.0        # ordinary lab traffic peaked at 3.8; a full table read scored 15
MIN_SPREAD = 0.3         # stops very regular traffic from making tiny changes look huge
MIN_BYTES = 100_000      # never alert below this
WARMUP_BYTES = 5_000_000
KEEP_DAYS = 7

# Slow leak: each window adds (score - BUILDUP_SLACK) and the sum never drops below 0.
# Normal bursts drain away again; a steady small excess keeps climbing.
BUILDUP_SLACK = 2.0
BUILDUP_LIMIT = 20.0
BUILDUP_CAP = 25.0       # so the alert clears soon after the leak stops

KNOWN_FILE = Path(os.environ.get("KNOWN_PEERS_FILE", "/config/known_peers.toml"))
UTC_OFFSET = timezone(timedelta(hours=float(os.environ.get("UTC_OFFSET", "9"))))
RECON_WINDOW = timedelta(minutes=10)
SCAN_PORTS = 5           # different ports from one address within RECON_WINDOW
FAILED_LOGINS = 5
DB_PORT = 5432
FAILED_LOGIN_BYTES = 400  # measured without TLS: a rejected login gets 218 bytes, the smallest real session 633
SPLIT_TOP_SHARE = 0.8    # a split leak: no single address takes 80% or more
ALL = "전체"

# Same time in earlier weeks. Traffic is also added up in 10-minute slots, kept for five weeks.
SLOT = timedelta(minutes=10)
WEEK, DAY = timedelta(days=7), timedelta(days=1)
KEEP_SLOT_DAYS = 36
REPEAT_WEEKS = 3         # a big job is expected if it came at this time in 3 of the last 4 weeks
REPEAT_DAYS = 5          # or on 5 of the last 7 days
REPEAT_RATIO = 1.5       # and today is at most 1.5 times as much in all
REPEAT_PEAK = 4          # and at most 4 times as much in one window (the same job is not always equally fast)

# 24-hour totals. Too small a leak for the 10-second tests still adds up over a day.
DAY_RATIO = 1.4
DAY_MIN = {"sent": 3_000_000, "rows": 300}  # at least this much more than usual (bytes, rows of personal data)
DAY_COVERED = 130        # an earlier day counts only if at least 130 of its 144 slots were recorded
DAY_REPEAT = DAY         # one unusual job stays in the total for a day: report it once

# Habits: how many rows of personal data an account usually reads at once.
SIZES = [(10, "1~10건"), (1000, "11~1,000건"), (math.inf, "1,000건 초과")]
HABIT_DAYS = 3           # seen on 3 earlier days: a habit. Also the days of records needed before judging

# Reads the audit log missed. PostgreSQL writes the row count when a read ends properly; a program that fetches in
# parts and then rolls back or disconnects (DBeaver's export) leaves nothing. The traffic still shows it.
UNLOGGED_BYTES = 500_000  # smaller connections are not checked; DBeaver's own start-up look-ups reach about 185 KB
MAX_ROW_BYTES = 1000      # more than this per recorded row: something was read that is not on record
AUDIT_WAIT = timedelta(seconds=15)  # audit lines may arrive a little after the connection ends
UNKNOWN = "(알 수 없음)"
ACCOUNTS_FILE = Path(os.environ.get("KNOWN_ACCOUNTS_FILE", "/config/known_accounts.toml"))


def limit_from(history):
    """Return (centre, spread, limit in bytes) for past window volumes."""
    if len(history) < MIN_HISTORY:
        return None, None, WARMUP_BYTES
    logs = [math.log1p(b) for b in history]
    centre = median(logs)
    spread = max(1.4826 * median(abs(x - centre) for x in logs), MIN_SPREAD)
    return centre, spread, max(math.expm1(centre + SCORE_LIMIT * spread), MIN_BYTES)


def parse_conn(raw):
    r = json.loads(raw)
    if r["id.resp_h"] != DB_IP or r["proto"] != "tcp":
        return None
    start = datetime.fromisoformat(r["ts"])
    return (r["uid"], start, r["id.orig_h"], r["id.resp_p"], r.get("resp_bytes", 0), r["id.orig_p"],
            start + timedelta(seconds=r.get("duration", 0)))


def parse_delta(raw):
    r = json.loads(raw)
    if r["id.resp_h"] == DB_IP:
        peer, sent = r["id.orig_h"], r["resp_bytes"]
    else:  # the DB opened the connection itself
        peer, sent = r["id.resp_h"], r["orig_bytes"]
    return r["uid"], r["seq"], datetime.fromisoformat(r["ts"]), peer, sent


def window_of(ts):
    return datetime.fromtimestamp(ts.timestamp() // WINDOW_S * WINDOW_S, timezone.utc)


def slot_of(ts):
    return datetime.fromtimestamp(ts.timestamp() // SLOT.total_seconds() * SLOT.total_seconds(), timezone.utc)


def parse_audit(raw):
    r = json.loads(raw)
    return (r["session"], r["line"], datetime.fromisoformat(r["ts"].replace(" UTC", "+00:00")), r["account"] or UNKNOWN,
            r["peer"] or UNKNOWN, r["program"], r["class"], r["command"], r["object"] or (UNKNOWN if r["class"] == "READ" else ""),
            None if r["command"] == "DECLARE CURSOR" else r["rows"], r.get("port"))


def report(cur, start, rule, peer, detail, account=""):
    new = cur.execute(
        """INSERT INTO finding (window_start, rule, peer, account, detail) VALUES (%s, %s, %s, %s, %s)
           ON CONFLICT (window_start, rule, peer, account) DO UPDATE SET detail = excluded.detail RETURNING xmax = 0""",
        (start, rule, peer, account, detail)).fetchone()[0]
    if new:
        print(f"FINDING {start:%H:%M:%S}Z {rule} {peer} {account}: {detail}", flush=True)


def parse_hours(name, hours):
    if hours is None:
        return None
    if not (isinstance(hours, list) and len(hours) == 2 and hours[0] != hours[1]
            and all(type(h) is int and 0 <= h <= 24 for h in hours)):
        raise ValueError(f"{name}: hours must be two different whole numbers from 0 to 24, such as [9, 19]")
    return tuple(hours)


def outside(hours, ts):
    """The local hour if it is outside the allowed hours, else None."""
    if hours is None:
        return None
    (lo, hi), hour = hours, ts.astimezone(UTC_OFFSET).hour
    return None if (lo <= hour < hi if lo < hi else hour >= lo or hour < hi) else hour


def parse_known(text):
    """Return {address: (from_hour, to_hour) or None} from known_peers.toml. Raises ValueError if it is wrong."""
    known = {}
    for p in tomllib.loads(text).get("peer", []):
        extra = set(p) - {"address", "note", "hours"}
        if extra:
            raise ValueError(f"unknown setting {sorted(extra)}")
        address = str(ip_address(p.get("address", "")))
        if address in known:
            raise ValueError(f"{address} is listed twice")
        known[address] = parse_hours(address, p.get("hours"))
    return known


def parse_accounts(text):
    """Return {"personal": [table], "accounts": {name: {"addresses", "programs", "hours"}}}. Raises ValueError."""
    data = tomllib.loads(text)
    strings = lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v)
    personal, accounts = data.get("personal_tables", []), {}
    if not strings(personal):
        raise ValueError("personal_tables must be a list of table names")
    for a in data.get("account", []):
        name, extra = a.get("name"), set(a) - {"name", "note", "addresses", "programs", "hours"}
        if not isinstance(name, str) or not name or extra:
            raise ValueError(f"account {name}: name is missing or unknown setting {sorted(extra)}")
        if name in accounts:
            raise ValueError(f"{name} is listed twice")
        for key in ("addresses", "programs"):
            if key in a and not strings(a[key]):
                raise ValueError(f"{name}: {key} must be a list of texts")
        accounts[name] = {"addresses": a.get("addresses"), "programs": a.get("programs"),
                          "hours": parse_hours(name, a.get("hours"))}
    return {"personal": personal, "accounts": accounts}


class ApprovedFile:
    """An approved list, re-read whenever the file changes. A broken edit keeps the last good list."""

    def __init__(self, path, parse):
        self.path, self.parse, self.error = path, parse, None
        self.text = path.read_text(encoding="utf-8-sig")
        self.value = parse(self.text)  # a broken file at start stops the detector
        print(f"{path.name}: {self.value}", flush=True)

    def refresh(self):
        try:
            text = self.path.read_text(encoding="utf-8-sig")
            if text == self.text:
                return
            self.text, self.error = text, None
            self.value = self.parse(text)
            print(f"{self.path.name}: {self.value}", flush=True)
        except (OSError, ValueError) as e:
            if str(e) != self.error:
                print(f"ERROR {self.path.name} not applied, keeping the previous list: {e}", flush=True)
            self.error = str(e)


def check_peer(cur, start, peer, known):
    """Report an unknown address or odd hours. Returns True if the address is not approved."""
    if peer not in known:
        report(cur, start, "낯선 접속", peer, "승인 목록에 없는 주소가 DB에 접속")
        return True
    hour = outside(known[peer], start)
    if hour is not None:
        report(cur, start, "시간 외 접속", peer, f"{hour}시에 접속 (허용 {known[peer][0]}시~{known[peer][1]}시)")
    return False


def is_expected(cur, start, peer, total):
    """True if this address moved about as much at about this time in earlier weeks, or on most recent days."""
    lo, hi = slot_of(start) - SLOT, slot_of(start) + 2 * SLOT  # a job may start 10 minutes early or late
    so_far = total + cur.execute(
        "SELECT coalesce(sum(db_sent), 0)::bigint FROM window_stat WHERE peer = %s AND window_start >= %s AND window_start < %s",
        (peer, lo, start)).fetchone()[0]
    for step, periods, needed in ((WEEK, 4, REPEAT_WEEKS), (DAY, 7, REPEAT_DAYS)):
        alike = cur.execute(
            """SELECT count(*) FROM generate_series(1, %s) k CROSS JOIN LATERAL (
                 SELECT sum(total) AS total, max(peak) AS peak FROM slot_stat WHERE kind = 'sent' AND name = %s
                 AND slot >= %s - k * %s AND slot < %s - k * %s) past
               WHERE past.total * %s >= %s AND past.peak * %s >= %s""",
            (periods, peer, lo, step, hi, step, REPEAT_RATIO, so_far, REPEAT_PEAK, total)).fetchone()[0]
        if alike >= needed:
            return True
    return False


def score_window(cur, start, peer, known):
    end = start + timedelta(seconds=WINDOW_S)
    if peer == ALL:
        total = cur.execute("SELECT coalesce(sum(db_sent), 0)::bigint FROM flow_delta WHERE ts >= %s AND ts < %s",
                            (start, end)).fetchone()[0]
        unknown = False
    else:
        total = cur.execute(
            "SELECT coalesce(sum(db_sent), 0)::bigint FROM flow_delta WHERE peer = %s AND ts >= %s AND ts < %s",
            (peer, start, end)).fetchone()[0]
        unknown = check_peer(cur, start, peer, known)
    # Suspect windows stay out of the history, so an attack does not become "normal".
    past = "SELECT db_sent FROM window_stat WHERE NOT suspect AND NOT expected AND window_start < %s AND {} ORDER BY window_start DESC LIMIT %s"
    for before, which, name in ((start - LAG, "peer = %s", peer), (start - LAG, "peer <> %s", ALL),
                                (start, "peer = %s", peer), (start, "peer <> %s", ALL)):
        history = cur.execute(past.format(which), (before, name, HISTORY)).fetchall()
        if len(history) >= MIN_HISTORY:
            break
    centre, spread, limit = limit_from([h[0] for h in history])
    score = None if centre is None else (math.log1p(total) - centre) / spread
    anomaly = total > limit
    expected = anomaly and is_expected(cur, start, peer, total)
    anomaly = anomaly and not expected

    buildup = 0.0
    if score is not None:
        prev = cur.execute("SELECT window_start, buildup FROM window_stat WHERE peer = %s AND window_start < %s "
                           "ORDER BY window_start DESC LIMIT 1", (peer, start)).fetchone()
        if prev:
            quiet = (start - prev[0]).total_seconds() / WINDOW_S - 1  # windows without any traffic
            buildup = max(0.0, prev[1] - quiet * BUILDUP_SLACK)
        buildup = min(BUILDUP_CAP, max(0.0, buildup + (0 if expected else min(score, SCORE_LIMIT)) - BUILDUP_SLACK))
    building = buildup > BUILDUP_LIMIT
    slow = building and not expected and score > BUILDUP_SLACK  # quiet windows after a leak are not reported again
    if building:  # the climb that led here was part of the leak too
        cur.execute(
            """UPDATE window_stat SET suspect = true WHERE peer = %s AND NOT suspect AND window_start < %s
               AND window_start > coalesce((SELECT max(window_start) FROM window_stat
                 WHERE peer = %s AND window_start < %s AND buildup = 0), '-infinity')""",
            (peer, start, peer, start))

    if peer != ALL:
        if anomaly:
            report(cur, start, "대량 유출", peer, f"10초에 {total / 1000:,.0f} KB (기준 {limit / 1000:,.0f} KB)")
        elif slow:
            report(cur, start, "느린 유출", peer, f"평소보다 많은 상태가 이어짐, 이번 10초 {total / 1000:,.0f} KB")
        suspect = anomaly or building or unknown
    else:
        explained = cur.execute("SELECT 1 FROM finding WHERE window_start = %s AND rule IN ('대량 유출', '느린 유출')",
                                (start,)).fetchone()
        if (anomaly or slow) and not explained:
            peers, top = cur.execute(
                "SELECT count(*), coalesce(max(db_sent), 0) FROM window_stat WHERE window_start = %s AND peer <> %s",
                (start, ALL)).fetchone()
            if top < total * SPLIT_TOP_SHARE:  # otherwise it is one address, which has its own tests
                report(cur, start, "나눠서 유출", ALL, f"주소 {peers}개를 합쳐 10초에 {total / 1000:,.0f} KB")
        suspect = anomaly or building or cur.execute(
            "SELECT 1 FROM window_stat WHERE window_start = %s AND peer <> %s AND suspect", (start, ALL)).fetchone() is not None
    cur.execute(
        """INSERT INTO window_stat (window_start, peer, db_sent, score, limit_bytes, is_anomaly, buildup, suspect, expected)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
           ON CONFLICT (window_start, peer) DO UPDATE SET db_sent = excluded.db_sent, score = excluded.score,
             limit_bytes = excluded.limit_bytes, is_anomaly = excluded.is_anomaly,
             buildup = excluded.buildup, suspect = excluded.suspect,
             expected = excluded.expected""",
        (start, peer, total, score, limit, anomaly, buildup, suspect, expected))


def check_recon(cur, ts, peer, port, sent):
    failed = port == DB_PORT and 0 < sent < FAILED_LOGIN_BYTES
    if port == DB_PORT and not failed:
        return
    ports, fails = cur.execute(
        """SELECT count(DISTINCT port), count(*) FILTER (WHERE port = %s AND db_sent > 0 AND db_sent < %s)
           FROM conn_seen WHERE peer = %s AND ts > %s AND ts <= %s""",
        (DB_PORT, FAILED_LOGIN_BYTES, peer, ts - RECON_WINDOW, ts)).fetchone()
    if not failed and ports >= SCAN_PORTS:
        report(cur, window_of(ts), "포트 스캔", peer, f"10분 안에 서로 다른 포트 {ports}개 시도")
    if failed and fails >= FAILED_LOGINS:
        report(cur, window_of(ts), "로그인 반복 실패", peer, f"10분 안에 {fails}번 실패")


def read_audit(cur, events, approved):
    """Save audit records and check each new one. Returns the (account, slot) pairs that read personal data."""
    touched = set()
    for e in sorted(events, key=lambda e: e[2]):
        if not cur.execute("""INSERT INTO audit_event VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                              ON CONFLICT DO NOTHING RETURNING 1""", e).fetchone():
            continue  # read again from Kafka
        _, _, ts, account, peer, program, kind, _, table, rows, _ = e
        if kind == "LOGIN":  # kept only to know whose connection it is
            continue
        start = window_of(ts)
        check_account(cur, ts, account, peer, program, approved)
        if kind == "READ" and table in approved["personal"]:
            check_habit(cur, start, account, peer, table, rows)
            touched.add((account, slot_of(ts)))
    return touched


def check_account(cur, ts, account, peer, program, approved):
    start, rule, wrong = window_of(ts), approved["accounts"].get(account), []
    if rule is None:
        wrong.append("목록에 없는 계정")
    else:
        if rule["addresses"] is not None and peer not in rule["addresses"]:
            wrong.append("등록되지 않은 주소")
        if rule["programs"] is not None and program not in (UNKNOWN, *rule["programs"]):
            wrong.append(f"등록되지 않은 프로그램 '{program}'")
        hour = outside(rule["hours"], ts)
        if hour is not None:
            report(cur, start, "시간 외 접속", peer,
                   f"계정 {account}: {hour}시에 사용 (허용 {rule['hours'][0]}시~{rule['hours'][1]}시)", account)
    if wrong:
        report(cur, start, "계정 오용", peer, f"계정 {account}: {', '.join(wrong)}", account)


def check_unlogged(cur, now, approved):
    """Compare each finished connection with its audit records. If it carried far more than the recorded rows
    explain, record a read with an unknown number of rows under the account that logged in."""
    for uid, start, peer, port, sent, ended in cur.execute(
            f"""UPDATE conn_seen SET checked = true WHERE NOT checked AND client_port IS NOT NULL AND port = {DB_PORT}
                AND db_sent >= {UNLOGGED_BYTES} AND ended < %s RETURNING uid, ts, peer, client_port, db_sent, ended""",
            (now - AUDIT_WAIT,)).fetchall():
        rows, account, program = cur.execute(
            """SELECT coalesce(sum(rows), 0)::bigint, max(account), (array_agg(program ORDER BY ts DESC, line DESC))[1]
               FROM audit_event WHERE peer = %s AND port = %s AND ts > %s AND ts < %s""",
            (peer, port, start - timedelta(seconds=5), ended + timedelta(seconds=5))).fetchone()
        if sent <= rows * MAX_ROW_BYTES:
            continue
        account, program = account or UNKNOWN, program or UNKNOWN
        cur.execute("INSERT INTO audit_event VALUES (%s, -1, %s, %s, %s, %s, 'READ', 'UNLOGGED', %s, NULL, %s, %s) "
                    "ON CONFLICT DO NOTHING", (uid, ended, account, peer, program, UNKNOWN, port, sent))
        print(f"UNLOGGED {ended:%H:%M:%S}Z {peer} {account} '{program}': {sent:,} bytes, {rows} rows on record", flush=True)
        if account != UNKNOWN:
            check_account(cur, ended, account, peer, program, approved)


def check_habit(cur, start, account, peer, table, rows):
    size = next(name for most, name in SIZES if rows <= most)
    today = start.astimezone(UTC_OFFSET).date()
    recorded, alike = cur.execute(
        """SELECT count(DISTINCT day), count(DISTINCT day) FILTER (WHERE object = %s AND size = %s)
           FROM habit WHERE account = %s AND day < %s""", (table, size, account, today)).fetchone()
    if recorded >= HABIT_DAYS > alike:
        report(cur, start, "낯선 조회", peer,
               f"계정 {account}: {table}에서 {rows:,}건 조회. 이 계정이 한 번에 이만큼({size}) 조회한 날은 지난 5주에 {alike}일", account)
    cur.execute("""INSERT INTO habit VALUES (%s, %s, %s, %s, 1, %s) ON CONFLICT (day, account, object, size)
                   DO UPDATE SET lookups = habit.lookups + 1, rows = habit.rows + excluded.rows""",
                (today, account, table, size, rows))


def add_slots(cur, sent, rows, personal):
    """Bring the 10-minute totals up to date for the (name, slot) pairs that changed."""
    for name, slot in sent:
        cur.execute("""INSERT INTO slot_stat SELECT 'sent', %s, %s, sum(db_sent), max(db_sent) FROM window_stat
                         WHERE peer = %s AND window_start >= %s AND window_start < %s HAVING count(*) > 0
                       ON CONFLICT (kind, name, slot) DO UPDATE SET total = excluded.total, peak = excluded.peak""",
                    (name, slot, name, slot, slot + SLOT))
    for name, slot in rows:
        cur.execute("""INSERT INTO slot_stat SELECT 'rows', %s, %s, sum(rows), max(rows) FROM audit_event
                         WHERE account = %s AND ts >= %s AND ts < %s AND class = 'READ' AND object = ANY(%s) HAVING count(*) > 0
                       ON CONFLICT (kind, name, slot) DO UPDATE SET total = excluded.total, peak = excluded.peak""",
                    (name, slot, name, slot, slot + SLOT, personal))


def check_day(cur, end):
    """Compare the 24 hours before end with the same 24 hours of earlier weeks, or of earlier days while weeks are missing."""
    def covered(step, periods):
        return [end - k * step for k in range(1, periods + 1) if cur.execute(
            "SELECT count(*) FROM slot_stat WHERE kind = 'sent' AND name = %s AND slot >= %s AND slot < %s",
            (ALL, end - k * step - DAY, end - k * step)).fetchone()[0] >= DAY_COVERED]

    # Earlier days get 10 minutes more on both sides, so a nightly job that starts a little earlier or later
    # than usual is not counted twice today and once back then.
    weeks = covered(WEEK, 4)
    earlier, usual_of = (weeks, median) if len(weeks) >= 3 else (covered(DAY, 7), max)
    if len(earlier) < 3:
        return
    for kind, name, *totals in cur.execute(
            """SELECT kind, name, sum(total) FILTER (WHERE slot >= %s - interval '1 day')::bigint AS now, {}
               FROM slot_stat WHERE slot >= %s AND slot < %s GROUP BY kind, name
               HAVING sum(total) FILTER (WHERE slot >= %s - interval '1 day') IS NOT NULL
               ORDER BY name = %s""".format(", ".join(
                "coalesce(sum(total) FILTER (WHERE slot >= %s AND slot < %s), 0)::bigint" for _ in earlier)),
            (end, *(t for e in earlier for t in (e - DAY - SLOT, e + SLOT)), min(earlier) - DAY - SLOT, end, end, ALL)).fetchall():
        now, usual = totals[0], usual_of(totals[1:])
        if now <= max(usual * DAY_RATIO, usual + DAY_MIN[kind]):
            continue
        account = name if kind == "rows" else ""
        peer = name
        if account:
            peer = cur.execute("SELECT peer FROM audit_event WHERE account = %s AND ts < %s ORDER BY ts DESC LIMIT 1",
                               (account, end)).fetchone()
            peer = peer[0] if peer else ALL
        # Do not repeat it for a day. The total of all addresses is news only if no single address explains it.
        if cur.execute("SELECT 1 FROM finding WHERE rule = '하루 합계 초과' AND account = %s AND (peer = %s OR account <> '' OR %s = %s) "
                       "AND window_start > %s AND window_start <= %s",
                       (account, peer, name, ALL, end - DAY_REPEAT, end)).fetchone():
            continue
        text = (f"계정 {account}: 24시간 동안 개인정보 {now:,}건 조회 (평소 {usual:,.0f}건)" if account
                else f"24시간 동안 {now / 1e6:,.1f} MB (평소 {usual / 1e6:,.1f} MB)")
        report(cur, end, "하루 합계 초과", peer, text, account)


def process(cur, rows, conns, events, known, approved):
    """One batch of records. known: approved addresses, approved: approved accounts and personal tables."""
    cur.executemany("INSERT INTO flow_delta VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING", rows)
    touched = {(window_of(r[2]), r[3]) for r in rows}
    for start in sorted({t[0] for t in touched}):
        for peer in sorted(p for t, p in touched if t == start):
            score_window(cur, start, peer, known)
        score_window(cur, start, ALL, known)  # after the peers: it looks at their results
    cur.executemany("INSERT INTO conn_seen (uid, ts, peer, port, db_sent, client_port, ended) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING", conns)
    for conn in sorted(conns, key=lambda c: c[1]):
        check_recon(cur, *conn[1:5])
    read = read_audit(cur, events, approved)
    if rows:
        check_unlogged(cur, max(r[2] for r in rows), approved)
    add_slots(cur, {(p, slot_of(t)) for t, p in touched} | {(ALL, slot_of(t)) for t, _ in touched}, read, approved["personal"])


def create_agent_role(db):
    """Done here and not in store/init.sh, so a store that already exists gets the account too."""
    if not db.execute("SELECT 1 FROM pg_roles WHERE rolname = 'agent'").fetchone():
        db.execute("CREATE ROLE agent")
    db.execute(sql.SQL("ALTER ROLE agent LOGIN PASSWORD {}").format(sql.Literal(os.environ["AGENT_PASSWORD"])))


def main():
    known, approved = ApprovedFile(KNOWN_FILE, parse_known), ApprovedFile(ACCOUNTS_FILE, parse_accounts)
    consumer = Consumer({
        "bootstrap.servers": "kafka:9092", "group.id": "detector",
        "auto.offset.reset": "earliest", "enable.auto.commit": False,
        "topic.metadata.refresh.interval.ms": 5000,  # the topic may not exist yet on first start
        "queued.max.messages.kbytes": 4096,
    })
    consumer.subscribe(["zeek.conn_delta", "zeek.conn", "db.audit"])
    # Leave Kafka properly when stopped. Otherwise the next start waits almost a minute for this one to time out.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit())
    atexit.register(consumer.close)
    cleaned, day_checked = 0.0, None
    with psycopg.connect() as db:  # PG* environment variables
        create_agent_role(db)
        db.execute(Path(__file__).with_name("schema.sql").read_text(encoding="utf-8"))
        db.commit()
        print("detector started", flush=True)
        while True:
            known.refresh()
            approved.refresh()
            rows, conns, events = [], [], []
            for m in consumer.consume(500, timeout=1.0):
                if m.error():
                    if m.error().code() == KafkaError.UNKNOWN_TOPIC_OR_PART:
                        continue
                    raise KafkaException(m.error())
                try:
                    if m.topic() == "zeek.conn_delta":
                        rows.append(parse_delta(m.value()))
                    elif m.topic() == "db.audit":
                        events.append(parse_audit(m.value()))
                    elif conn := parse_conn(m.value()):
                        conns.append(conn)
                except (AttributeError, KeyError, TypeError, ValueError) as e:  # one damaged record must not stop detection
                    print(f"ERROR skipped a damaged record from {m.topic()}: {type(e).__name__}: {e}", flush=True)
            if rows or conns or events:
                with db.transaction(), db.cursor() as cur:
                    process(cur, rows, conns, events, known.value, approved.value)
                    if rows and day_checked != (slot := slot_of(max(r[2] for r in rows))):
                        check_day(cur, slot)  # once per finished 10-minute slot
                        day_checked = slot
                consumer.commit(asynchronous=False)  # only after the results are saved
            if time.monotonic() - cleaned > 3600 or not cleaned:
                with db.transaction():
                    db.execute("DELETE FROM flow_delta WHERE ts < now() - make_interval(days => %s)", (KEEP_DAYS,))
                    db.execute("DELETE FROM conn_seen WHERE ts < now() - make_interval(days => %s)", (KEEP_DAYS,))
                    db.execute("DELETE FROM window_stat WHERE window_start < now() - make_interval(days => %s)", (KEEP_DAYS,))
                    db.execute("DELETE FROM finding WHERE window_start < now() - make_interval(days => %s)", (KEEP_DAYS,))
                    db.execute("DELETE FROM audit_event WHERE ts < now() - make_interval(days => %s)", (KEEP_DAYS,))
                    db.execute("DELETE FROM slot_stat WHERE slot < now() - make_interval(days => %s)", (KEEP_SLOT_DAYS,))
                    db.execute("DELETE FROM habit WHERE day < now() - make_interval(days => %s)", (KEEP_SLOT_DAYS,))
                cleaned = time.monotonic()


if __name__ == "__main__":
    main()
