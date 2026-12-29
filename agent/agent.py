"""Investigates findings and writes one report per incident for a person to read.

  1. group   findings less than GAP apart are one incident
  2. gather  read-only queries on the results store -> "facts" (sizes, addresses, times; no content)
  3. write   a writer turns the facts into a report. WRITERS is the only part to change for an AI model.
  4. save    into the table report, which Grafana shows

It only suggests actions. Its database account can read the evidence and write reports, nothing else.
"""
import json
import os
import time
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

GAP = timedelta(minutes=5)       # quiet this long: the incident is over
SETTLE = timedelta(seconds=30)   # wait this long after the first finding, so the first report is not half empty
REFRESH = timedelta(minutes=30)  # rewrite a long incident at least this often
CLIMB = timedelta(minutes=10)    # a slow leak starts before its first finding
WINDOW = timedelta(seconds=10)   # same as WINDOW_S in detector.py
DB_PORT = 5432
FAILED_LOGIN_BYTES = 400         # same as in detector.py
ROW_BYTES = 175                  # one fake customer row on the wire
SPLIT_SHARE = 0.05               # in a split leak, an address with less than this is a bystander
MANY_BYTES = 5_000_000
UNLOGGED_BYTES = 500_000         # these two: same as in detector.py
MAX_ROW_BYTES = 1000
UTC_OFFSET = timezone(timedelta(hours=float(os.environ.get("UTC_OFFSET", "9"))))
KNOWN_FILE = Path(os.environ.get("KNOWN_PEERS_FILE", "/config/known_peers.toml"))
ACCOUNTS_FILE = Path(os.environ.get("KNOWN_ACCOUNTS_FILE", "/config/known_accounts.toml"))
ALL = "전체"
LOCAL = "[local]"                # used inside the DB server itself: no address to look up or approve
RISKS = ["보통", "높음", "심각"]
LEAKS = {"대량 유출", "느린 유출", "나눠서 유출"}
RECON = {"포트 스캔", "로그인 반복 실패"}
DAY_TOTAL = "하루 합계 초과"
DAY = timedelta(days=1)


# --- 1. group -----------------------------------------------------------------------------

def group(findings):
    """Split findings (sorted by time) wherever there is a quiet stretch of GAP or more."""
    incidents = []
    for f in findings:
        if incidents and f["window_start"] - incidents[-1][-1]["window_start"] < GAP:
            incidents[-1].append(f)
        else:
            incidents.append([f])
    return incidents


# --- 2. gather ----------------------------------------------------------------------------

def local(ts):
    return ts.astimezone(UTC_OFFSET).strftime("%Y-%m-%d %H:%M:%S")


def approved():
    """{address: note}, or None if the list cannot be read (the detector then uses its last good copy)."""
    try:
        peers = tomllib.loads(KNOWN_FILE.read_text(encoding="utf-8-sig")).get("peer", [])
        return {p["address"]: p.get("note", "") for p in peers}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def account_list():
    """({account: note}, personal tables). Both empty if the list cannot be read."""
    try:
        data = tomllib.loads(ACCOUNTS_FILE.read_text(encoding="utf-8-sig"))
        return {a["name"]: a.get("note", "") for a in data.get("account", [])}, data.get("personal_tables", [])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}, []


def about_accounts(cur, peer, rules, since, end):
    """What was read from this address, from the DB's audit records: account, program, table, number of look-ups and rows."""
    if DAY_TOTAL in rules:
        since = min(since, end - DAY)
    notes, personal = account_list()
    rows = cur.execute("""
        SELECT account, program, object AS "table", count(*) AS lookups, coalesce(sum(rows), 0)::bigint AS rows,
               count(*) FILTER (WHERE rows IS NULL) AS uncounted_reads, coalesce(sum(bytes), 0)::bigint AS uncounted_bytes,
               coalesce(max(rows), 0) AS most_rows_at_once, min(ts) AS first, max(ts) AS last
        FROM audit_event WHERE peer = %s AND ts > %s AND ts < %s AND class = 'READ' AND object <> ''
        GROUP BY 1, 2, 3 ORDER BY 7 DESC, 5 DESC LIMIT 10""", (peer, since, end)).fetchall()
    return [r | {"note": notes.get(r["account"], ""), "personal": r["table"] in personal,
                 "first": local(r["first"]), "last": local(r["last"])} for r in rows]


def one(cur, query, *args):
    return cur.execute(query, args).fetchone()


def about_peer(cur, peer, rules, start, end, after, known):
    since = max(start - CLIMB, after)
    volume = one(cur, """
        SELECT coalesce(sum(db_sent) FILTER (WHERE suspect), 0)::bigint AS sent, coalesce(max(db_sent), 0) AS peak
        FROM window_stat WHERE peer = %s AND window_start > %s AND window_start < %s""", peer, since, end)
    usual = one(cur, """
        SELECT percentile_disc(0.5) WITHIN GROUP (ORDER BY db_sent) AS median, count(*) AS n
        FROM window_stat WHERE peer = %s AND NOT suspect AND window_start < %s""", peer, start)
    seen = one(cur, "SELECT min(ts) AS first FROM flow_delta WHERE peer = %s", peer)["first"]
    earlier = cur.execute("""
        SELECT DISTINCT rule FROM finding WHERE peer = %s AND window_start < %s ORDER BY rule""", (peer, start)).fetchall()
    facts = {
        "address": peer,
        "approved": None if known is None else peer in known,
        "note": "DB 서버 안에서 직접 접속" if peer == LOCAL else (known or {}).get(peer, ""),
        "rules": sorted(rules),
        "first_seen": local(seen) if seen else None,
        "new_address": bool(seen and seen >= since),
        "bytes_in_suspect_windows": volume["sent"],
        "peak_bytes_per_10s": volume["peak"],
        "usual_bytes_per_10s": usual["median"] if usual["n"] >= 30 else None,
        "earlier_rules": [r["rule"] for r in earlier],
        "reads": about_accounts(cur, peer, rules, since, end),
    }
    if "포트 스캔" in rules:
        ports = cur.execute("""
            SELECT port, max(db_sent) > 0 AS answered FROM conn_seen
            WHERE peer = %s AND ts > %s AND ts < %s GROUP BY port ORDER BY port""", (peer, since, end)).fetchall()
        facts["ports_tried"] = [p["port"] for p in ports]
        facts["ports_answered"] = [p["port"] for p in ports if p["answered"]]
    if "로그인 반복 실패" in rules:
        login = one(cur, """
            WITH c AS (SELECT ts, db_sent < %s AS failed FROM conn_seen
                       WHERE peer = %s AND port = %s AND db_sent > 0 AND ts > %s AND ts < %s)
            SELECT count(*) FILTER (WHERE failed) AS failed,
                   count(*) FILTER (WHERE NOT failed AND ts > (SELECT min(ts) FROM c WHERE failed)) AS ok_after
            FROM c""", FAILED_LOGIN_BYTES, peer, DB_PORT, since, end)
        facts["failed_logins"] = login["failed"]
        facts["sessions_after_first_failure"] = login["ok_after"]
    return facts


def gather(cur, findings, after, closed, known):
    """Everything the report may say. This is also all that a model would be given."""
    start, last = findings[0]["window_start"], findings[-1]["window_start"]
    end = last + WINDOW
    by_peer, timeline = {}, {}
    for f in findings:
        if f["peer"] != ALL:
            by_peer.setdefault(f["peer"], set()).add(f["rule"])
        t = timeline.setdefault((f["rule"], f["peer"], f["account"]), {
            "rule": f["rule"], "address": f["peer"], "account": f["account"], "first": local(f["window_start"]), "times": 0})
        t.update(last=local(f["window_start"]), times=t["times"] + 1, detail=f["detail"])
    split = [f["window_start"] for f in findings if f["rule"] == "나눠서 유출"]
    if split:
        sent = {r["peer"]: r["sent"] for r in cur.execute("""
            SELECT peer, sum(db_sent)::bigint AS sent FROM window_stat
            WHERE window_start = ANY(%s) AND peer <> %s GROUP BY peer""", (split, ALL))}
        for peer, n in sent.items():
            if n >= sum(sent.values()) * SPLIT_SHARE:
                by_peer.setdefault(peer, set()).add("나눠서 유출")
    peers = [about_peer(cur, p, r, start, end, after, known) for p, r in sorted(by_peer.items())]
    leaking = [p for p in peers if LEAKS & set(p["rules"])]
    facts = {
        "started": local(start), "last_finding": local(last), "ongoing": not closed,
        "timeline": list(timeline.values()),
        "addresses": peers,
        "leak_bytes": sum(p["bytes_in_suspect_windows"] for p in leaking),
    }
    facts["risk"] = risk_of(facts)
    return facts


def risk_of(facts):
    rules = {t["rule"] for t in facts["timeline"]}
    leaking = [p for p in facts["addresses"] if LEAKS & set(p["rules"])]
    if rules & LEAKS:
        known_bad = any(p["approved"] is False or RECON & set(p["rules"] + p["earlier_rules"]) for p in leaking)
        return "심각" if known_bad or facts["leak_bytes"] >= MANY_BYTES else "높음"
    if rules & {DAY_TOTAL, "계정 오용"}:
        return "높음"
    got_in = any(p["approved"] is False and p.get("sessions_after_first_failure") for p in facts["addresses"])
    return "높음" if got_in else "보통"


# --- 3. write -----------------------------------------------------------------------------
# A writer takes the facts and returns {"title", "risk", "what", "who", "why", "other", "next", "unknown"}:
# title and risk are text, the rest are lists of sentences. See check().

def size(n):
    return f"{n / 1e6:,.1f} MB" if n >= 1e6 else f"{n / 1e3:,.1f} KB"


def write_with_rules(facts):
    peers, rules = facts["addresses"], {t["rule"] for t in facts["timeline"]}
    leaking = [p for p in peers if LEAKS & set(p["rules"])]
    strangers = [p for p in peers if p["approved"] is False and p["address"] != LOCAL]
    r = {"risk": facts["risk"], "what": [], "who": [], "why": [], "other": [], "next": [], "unknown": []}

    main = next((x for x in ("대량 유출", "나눠서 유출", "느린 유출", DAY_TOTAL, "계정 오용", "낯선 조회", "로그인 반복 실패", "포트 스캔", "시간 외 접속", "낯선 접속")
                 if x in rules), "이상 행동")
    names = [p["address"] for p in (leaking or [p for p in peers if main in p["rules"]])]
    r["title"] = f"{main}: {names[0] if len(names) == 1 else f'주소 {len(names)}개'}"
    if rules & LEAKS:
        r["title"] += f", 약 {size(facts['leak_bytes'])}"

    accounts = sorted({t["account"] for t in facts["timeline"] if t.get("account") and t["rule"] == main})
    if accounts:
        r["title"] += f", 계정 {', '.join(accounts)}"

    for rule in dict.fromkeys(t["rule"] for t in facts["timeline"]):
        same = [t for t in facts["timeline"] if t["rule"] == rule]
        first, last = min(t["first"] for t in same), max(t["last"] for t in same)
        where = same[0]["address"] if len(same) == 1 else f"주소 {len(same)}개"
        r["what"].append(f"{first[5:]}{f' ~ {last[11:]}' if last != first else ''} **{rule}** "
                         f"({where}, {sum(t['times'] for t in same)}회): {same[-1]['detail']}")

    for p in peers:
        status = {True: "승인된 주소", False: "승인 목록에 없는 주소", None: "승인 여부 확인 불가"}[p["approved"]]
        text = f"**{p['address']}** ({p['note'] if p['address'] == LOCAL else status + (', ' + p['note'] if p['note'] else '')})"
        if p["new_address"]:
            text += ", 이번에 처음 접속"
        elif p["first_seen"]:
            text += f", 기록상 첫 접속 {p['first_seen'][5:16]}"
        if p["earlier_rules"]:
            text += f", 이전에도 탐지됨: {', '.join(p['earlier_rules'])}"
        r["who"].append(text)

    if leaking:
        r["why"].append(f"의심 구간에 DB가 보낸 양은 모두 {size(facts['leak_bytes'])}입니다. 고객 정보였다면 최대 약 "
                        f"{facts['leak_bytes'] // ROW_BYTES:,}건 분량입니다.")
    for p in sorted(leaking, key=lambda p: -p["bytes_in_suspect_windows"])[:3]:
        usual = p["usual_bytes_per_10s"]
        r["why"].append(f"{p['address']}: 10초에 최대 {size(p['peak_bytes_per_10s'])}를 받았습니다."
                        + (f" 평소에는 {size(usual)} 정도입니다." if usual else ""))
    for p in peers:
        for a in sorted((a for a in p["reads"] if a["personal"]), key=lambda a: a["account"] not in accounts)[:5]:
            r["why"].append(f"{p['address']}에서 계정 **{a['account']}**{f' ({a['note']})' if a['note'] else ''}이(가) "
                            f"프로그램 '{a['program']}'으로 {a['table']}을(를) {a['lookups']:,}번, 모두 {a['rows']:,}건 조회했습니다 "
                            f"(한 번에 최대 {a['most_rows_at_once']:,}건, {a['first'][5:]} ~ {a['last'][11:]}).")
        for a in [a for a in p["reads"] if a["uncounted_reads"]][:5]:
            amount = (f"약 {size(a['uncounted_bytes'])}를 받았는데, **몇 건인지 DB 기록에 남지 않았습니다**. 고객 정보였다면 최대 약 "
                      f"{a['uncounted_bytes'] // ROW_BYTES:,}건 분량입니다." if a["uncounted_bytes"]
                      else f"건수가 기록되지 않는 방식(커서)으로 {a['uncounted_reads']:,}번 조회했습니다.")
            r["why"].append(f"{p['address']}에서 계정 **{a['account']}**이(가) 프로그램 '{a['program']}'으로 {amount}")
        sent, rows = p["bytes_in_suspect_windows"], sum(a["rows"] for a in p["reads"])
        if p in leaking and sent >= UNLOGGED_BYTES and sent > rows * MAX_ROW_BYTES:
            r["why"].append(f"{p['address']}: **전송량과 조회 기록이 맞지 않습니다.** 의심 구간에 {size(sent)}가 나갔지만 기록된 조회는 모두 "
                            f"{rows:,}건입니다. 건수가 빠진 큰 조회가 있었다는 뜻이니 전송량을 기준으로 판단합니다.")
    for p in peers:
        if "ports_tried" in p:
            opened = ", ".join(map(str, p["ports_answered"])) or "없음"
            r["why"].append(f"{p['address']}: 포트 {len(p['ports_tried'])}개를 시도했습니다. 데이터를 보낸 포트: {opened}.")
        if "failed_logins" in p:
            r["why"].append(f"{p['address']}: 로그인에 {p['failed_logins']}번 실패했습니다.")
            if p["approved"] is False and p["sessions_after_first_failure"]:
                r["why"].append(f"{p['address']}: 실패가 시작된 뒤 **접속에 {p['sessions_after_first_failure']}번 성공**했습니다. "
                                "비밀번호가 뚫렸을 수 있습니다.")
        if LEAKS & set(p["rules"]) and RECON & set(p["rules"] + p["earlier_rules"]):
            r["why"].append(f"{p['address']}: 유출 의심 말고도 사전 정찰(포트 스캔이나 로그인 실패) 기록이 있습니다. "
                            "공격일 가능성을 높이는 점입니다.")

    if any(p["address"] == LOCAL for p in peers):
        r["other"].append("관리자가 DB 서버 안에서 한 작업. 랩을 처음 켤 때 DB를 만드는 작업도 여기에 해당")
    if any("계정 오용" in p["rules"] and p["address"] != LOCAL for p in peers):
        r["other"].append("담당자가 다른 PC나 프로그램으로 접속했거나, 바뀐 서버를 계정 목록에 반영하지 않음")
    if "낯선 조회" in rules:
        r["other"].append("새로 맡은 업무나 한 번뿐인 확인 작업")
    if DAY_TOTAL in rules:
        r["other"].append("월말 정산이나 행사처럼 매주 있지 않은 일, 또는 업무량 증가")
    if any(p["approved"] for p in leaking):
        r["other"].append("승인된 서버의 새 배치 작업, 백업, 보고서 추출")
    if strangers:
        r["other"].append("담당자가 DB 관리 도구(DBeaver 등)로 접속했거나, 새 서버를 승인 목록에 넣지 않음")
    if "로그인 반복 실패" in rules:
        r["other"].append("비밀번호를 바꾼 뒤 예전 설정이 남은 프로그램")
    if "포트 스캔" in rules:
        r["other"].append("사내 점검 도구나 자산 조사")
    if "시간 외 접속" in rules:
        r["other"].append("야간 작업이나 장애 대응")

    if leaking and facts["ongoing"]:
        r["next"].append(f"지금도 진행 중일 수 있습니다. {', '.join(names)}의 DB 접속을 끊을지 담당자가 바로 판단합니다.")
    if leaking:
        r["next"].append("위 계정이 그 시각에 어떤 업무를 했는지 확인해 실제로 나간 데이터를 가려냅니다.")
    if rules & {"계정 오용", "낯선 조회", DAY_TOTAL} and accounts:
        r["next"].append(f"계정 {', '.join(accounts)}의 담당자에게 본인이 쓴 것인지, 업무상 필요했는지 확인합니다. "
                         "아니라면 비밀번호를 바꿉니다.")
    if any(p["approved"] for p in leaking) or any(p["approved"] and RECON & set(p["rules"]) for p in peers):
        r["next"].append("승인된 서버에서 해당 시각에 실행된 프로그램과 로그인 기록을 확인합니다. 서버가 장악됐을 수 있습니다.")
    if strangers:
        r["next"].append(f"{', '.join(p['address'] for p in strangers)}의 주인을 찾습니다. 정당한 접속이면 승인 목록에 추가하고, "
                         "아니면 차단과 DB 비밀번호 교체를 검토합니다.")
    if "로그인 반복 실패" in rules:
        r["next"].append("비밀번호 추측이 의심되면 DB 비밀번호를 바꾸고 다른 계정도 확인합니다.")
    if "포트 스캔" in rules:
        r["next"].append("DB 서버에 열린 포트가 꼭 필요한 것뿐인지 확인합니다.")
    if "시간 외 접속" in rules:
        r["next"].append("그 시간에 예정된 작업이 있었는지 담당자에게 확인합니다.")
    if facts["risk"] == "심각":
        r["next"].append("개인정보 유출로 확인되면 신고 의무가 있을 수 있으니 개인정보 담당자에게 알립니다.")

    r["unknown"].append("계정, 테이블, 건수까지만 기록합니다. 어느 고객의 정보를 봤는지는 개인정보 보호를 위해 남기지 않습니다. "
                        "계정을 여러 사람이 함께 쓰면 누가 봤는지도 알 수 없습니다.")
    if any(p["approved"] and "failed_logins" in p for p in peers):
        r["unknown"].append("승인된 서버는 평소에도 접속하므로, 추측한 비밀번호가 맞았는지는 구분할 수 없습니다.")
    if any(p["approved"] is None for p in peers):
        r["unknown"].append("승인 목록 파일을 읽지 못해 승인 여부를 확인하지 못했습니다.")
    return r


def write_with_claude(facts):
    from claude_writer import write_with_claude as write_it  # loaded only when it is used, to save memory
    return write_it(facts)


WRITERS = {"rules": write_with_rules, "claude": write_with_claude}
SECTIONS = [("what", "무슨 일이 있었나"), ("who", "누가"), ("why", "근거"), ("other", "정상일 가능성"),
            ("next", "다음 할 일 (제안)"), ("unknown", "확인하지 못한 것")]


def check(report, facts):
    """Never trust a writer blindly: wrong shape is an error, and it cannot rate the risk below our own rules."""
    if not isinstance(report["title"], str) or report["risk"] not in RISKS:
        raise ValueError("bad title or risk")
    for key, _ in SECTIONS:
        if not isinstance(report[key], list) or not all(isinstance(s, str) for s in report[key]):
            raise ValueError(f"{key} must be a list of sentences")
    return report | {"risk": max(report["risk"], facts["risk"], key=RISKS.index)}


def write(facts, name):
    """Returns (report, writer used). If the chosen writer fails, the built-in one still delivers a report."""
    try:
        return check(WRITERS[name](facts), facts), name
    except Exception as e:  # a missing report is worse than a plain one
        if name == "rules":
            raise
        print(f"ERROR writer {name} failed, using the built-in one: {type(e).__name__}: {e}", flush=True)
        return check(write_with_rules(facts), facts), "rules"


def to_markdown(report, facts):
    state = "진행 중" if facts["ongoing"] else "종료"
    lines = [f"## {report['title']}", "",
             f"**위험도 {report['risk']}** · {state} · {facts['started']} ~ {facts['last_finding'][11:]}"]
    for key, heading in SECTIONS:
        if report[key]:
            lines += ["", f"### {heading}", ""]
            lines += [f"{f'{i}.' if key == 'next' else '-'} {s}" for i, s in enumerate(report[key], 1)]
    return "\n".join(lines + ["", "_에이전트는 제안만 합니다. 차단이나 설정 변경은 하지 않습니다._"])


# --- 4. save ------------------------------------------------------------------------------

def due(old, findings, closed, clock):
    """Write on the first settled look, when a new kind or address joins, now and then, and at the end."""
    if old is None:
        return closed or clock - findings[0]["window_start"] >= SETTLE
    pairs = {(t["rule"], t["address"], t.get("account", "")) for t in old["facts"]["timeline"]}
    return closed or {(f["rule"], f["peer"], f["account"]) for f in findings} != pairs or clock - old["data_until"] >= REFRESH


def step(db, writer):
    """Look once. Returns how many reports were written."""
    written = 0
    with db.transaction(), db.cursor(row_factory=dict_row) as cur:
        # The clock is the newest traffic record, not the wall clock: if the pipeline stalls, nothing "ends".
        clock = one(cur, "SELECT max(ts) AS t FROM flow_delta")["t"]
        if clock is None:
            return 0
        after = one(cur, "SELECT max(last_finding) AS t FROM report WHERE closed")["t"] or datetime(2000, 1, 1, tzinfo=timezone.utc)
        findings = cur.execute(
            "SELECT * FROM finding WHERE window_start > %s ORDER BY window_start, rule, peer, account", (after,)).fetchall()
        known = approved()
        for found in group(findings):
            start, last = found[0]["window_start"], found[-1]["window_start"]
            closed = clock - last >= GAP + WINDOW
            old = one(cur, "SELECT facts, data_until FROM report WHERE started_at = %s", start)
            if due(old, found, closed, clock):
                facts = gather(cur, found, after, closed, known)
                report, used = write(facts, writer)
                cur.execute("""
                    INSERT INTO report (started_at, last_finding, closed, risk, title, body, facts, written_by, data_until, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, now())
                    ON CONFLICT (started_at) DO UPDATE SET last_finding = excluded.last_finding, closed = excluded.closed,
                      risk = excluded.risk, title = excluded.title, body = excluded.body, facts = excluded.facts,
                      written_by = excluded.written_by, data_until = excluded.data_until, updated_at = now()""",
                            (start, last, closed, report["risk"], report["title"], to_markdown(report, facts),
                             json.dumps(facts, ensure_ascii=False), used, clock))
                print(f"REPORT {local(start)} [{report['risk']}] {report['title']} ({'종료' if closed else '진행 중'})", flush=True)
                written += 1
            after = last
    return written


def main():
    writer = "claude" if os.environ.get("ANTHROPIC_API_KEY") else "rules"
    print(f"agent started, writer: {writer}", flush=True)
    while True:
        try:
            with psycopg.connect() as db:  # PG* environment variables
                while True:
                    step(db, writer)
                    time.sleep(5)
        except psycopg.Error as e:  # the store restarts, or the detector has not made the tables yet
            print(f"store not ready, trying again: {str(e).splitlines()[0]}", flush=True)
            time.sleep(5)


if __name__ == "__main__":
    main()
