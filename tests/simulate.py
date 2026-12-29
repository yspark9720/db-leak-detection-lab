"""Runs the detector's own functions on weeks of made-up office traffic and counts what it reports.

Every number here is generated. App traffic is drawn from ordinary 10-second volumes measured in this lab,
then shaped by hour, weekday and day-to-day variation. Each day runs in its own throwaway database, with the
five weeks before it already filled in, so the days can run side by side.

  normal   one week with nightly backups, reports and a month-end closing: everything reported is a false alarm
  attacks  one more day with quiet misuse of accounts: everything not reported is a miss
  totals   16 more weeks, 24-hour totals only: how often ordinary variation is reported
  drip     how long a very slow leak takes to show in the 24-hour total

  docker compose run --rm simulate [normal | attacks | totals | drip]
  Add -e SIM_SEED=word before simulate for other made-up weeks.
"""
import math
import os
import random
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import date, datetime, timedelta, timezone

import psycopg

sys.path.insert(0, "/")
import detector as det

det.print = lambda *a, **k: None  # main() lists the findings

KST = timezone(timedelta(hours=9))
APP, BATCH, STAFF = "172.31.250.20", "172.31.250.21", "172.31.250.22"
TABLE, ROW = "public.customers", 175
WEEK = [date(2026, 11, 26) + timedelta(days=i) for i in range(7)]  # Monday 30 November is also month end
ATTACK_DAY = date(2026, 12, 2)
WIN = timedelta(seconds=10)
SEED = os.environ.get("SIM_SEED", "nad")  # another word gives other weeks
HOUR = [.35, .3, .25, .25, .25, .3, .4, .6, .9, 1.2, 1.4, 1.4, 1.1, 1.3, 1.4, 1.4, 1.3, 1.2, 1.1, 1.1, 1.1, 1, .8, .5]


def day_of(day, pool):
    """Return ({window: {address: bytes}}, [(time, account, address, program, rows)]) for one Korean day."""
    rng = random.Random(f"{SEED}-{day}")
    midnight = datetime(day.year, day.month, day.day, tzinfo=KST).astimezone(timezone.utc)
    weekday, sent, reads = day.weekday(), defaultdict(Counter), []
    level = rng.lognormvariate(0, 0.08) * (0.6 if weekday >= 5 else 1) * (1 + (day - WEEK[0]).days / 700)
    for i in range(8640):
        h = i / 360
        shape = HOUR[int(h)] * (1 - h % 1) + HOUR[(int(h) + 1) % 24] * (h % 1)
        start = midnight + i * WIN
        n = int(rng.choice(pool) * level * shape)
        sent[start][APP] = n
        reads.append((start + WIN / 2, "app", APP, "shop-web", max(1, n // ROW // 3)))

    def job(hour, account, program, rows):
        start = midnight + timedelta(hours=hour, seconds=rng.uniform(-180, 180))
        parts = rng.randint(1, 3)
        for k in range(parts):
            sent[det.window_of(start) + k * WIN][BATCH] += int(rows * ROW / parts * rng.uniform(.97, 1.03))
        reads.append((start, account, BATCH, program, rows))

    job(2, "batch", "nightly-backup", 200_000)
    if weekday < 5:
        job(10, "report", "daily-report", 10_000)
        if weekday == 0:
            job(10.5, "report", "weekly-report", 40_000)
        for who in ("cs01", "cs02"):
            t = midnight + timedelta(hours=9, seconds=rng.uniform(0, 600))
            while t < midnight + timedelta(hours=18):
                rows = rng.randint(12, 41) if rng.random() < 1 / 8 else 1
                sent[det.window_of(t)][STAFF] += 950 + rows * ROW
                reads.append((t, who, STAFF, "cs-desk", rows))
                t += timedelta(seconds=rng.uniform(120, 600))
    if (day + timedelta(days=1)).day == 1:
        job(18.5, "report", "month-closing", 100_000)
    return sent, reads


def misuse(day, sent, reads):
    """Quiet misuse: small amounts, correct passwords, known addresses."""
    at = lambda h: datetime(day.year, day.month, day.day, tzinfo=KST).astimezone(timezone.utc) + timedelta(hours=h)
    cases = [("백업 계정으로 고객 1명 조회", "낯선 조회", "batch", at(14), BATCH, "nightly-backup", 1),
             ("앱 계정을 앱 서버에서 다른 프로그램으로", "계정 오용", "app", at(15), APP, "psql", 1),
             ("앱 계정을 상담원 PC에서", "계정 오용", "app", at(15.5), STAFF, "shop-web", 2),
             ("상담원이 2,000건 내려받기", "낯선 조회", "cs01", at(16), STAFF, "cs-desk", 2000),
             ("상담원 계정을 밤 10시에", "시간 외 접속", "cs02", at(22), STAFF, "cs-desk", 1)]
    for _, _, account, t, peer, program, rows in cases:
        sent[det.window_of(t)][peer] += 950 + rows * ROW
        reads.append((t, account, peer, program, rows))
    for i in range(300):  # cs02 looks up one person after another, all through the working day
        t = at(9.2 + i * 8.5 / 300)
        sent[det.window_of(t)][STAFF] += 950 + ROW
        reads.append((t, "cs02", STAFF, "cs-desk", 1))
    return [c[:3] for c in cases] + [("상담원이 한 명씩 300번 더 조회", "하루 합계 초과", "cs02")]


def slots_of(sent, reads):
    total, peak = Counter(), Counter()
    for start, by_peer in sent.items():
        for name, n in [*by_peer.items(), (det.ALL, sum(by_peer.values()))]:
            key = ("sent", name, det.slot_of(start))
            total[key] += n
            peak[key] = max(peak[key], n)
    for t, account, _, _, rows in reads:
        key = ("rows", account, det.slot_of(t))
        total[key] += rows
        peak[key] = max(peak[key], rows)
    return [(*k, n, peak[k]) for k, n in total.items()]


def scratch(name):
    with psycopg.connect(autocommit=True) as db:
        db.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        db.execute(f"CREATE DATABASE {name}")
    db = psycopg.connect(dbname=name)
    db.execute("SELECT pg_advisory_xact_lock(1)")  # roles are shared by all databases
    for role in ("agent", "grafana"):
        if not db.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone():
            db.execute(f"CREATE ROLE {role}")
    db.commit()
    with open("/schema.sql", encoding="utf-8") as f:
        db.execute(f.read())
    return db


def drop(name):
    with psycopg.connect(autocommit=True) as db:
        db.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


def fill(db, day, pool, weeks=5):
    """The weeks before day: 10-minute totals and habits, and the last two hours in full."""
    for back in range(weeks * 7, 0, -1):
        d = day - timedelta(days=back)
        sent, reads = day_of(d, pool)
        habits = defaultdict(lambda: [0, 0])
        for _, account, _, _, rows in reads:
            h = habits[account, next(n for m, n in det.SIZES if rows <= m)]
            h[0] += 1
            h[1] += rows
        with db.cursor() as cur:
            with cur.copy("COPY slot_stat FROM STDIN") as copy:
                for row in slots_of(sent, reads):
                    copy.write_row(row)
            cur.executemany("INSERT INTO habit VALUES (%s, %s, %s, %s, %s, %s)",
                            [(d, a, TABLE, s, n, r) for (a, s), (n, r) in habits.items()])
            if back == 1:
                last = {a: (t, a, p, prog, n) for t, a, p, prog, n in reads}
                cur.executemany("INSERT INTO audit_event VALUES (%s, 0, %s, %s, %s, %s, 'READ', 'SELECT', %s, %s)",
                                [(f"old-{a}", t, a, p, prog, TABLE, n) for t, a, p, prog, n in last.values()])
                recent = sorted(sent)[-720:]
                rows = [(w, p, n) for w in recent for p, n in [*sent[w].items(), (det.ALL, sum(sent[w].values()))]]
                cur.executemany("INSERT INTO window_stat (window_start, peer, db_sent, limit_bytes, is_anomaly) "
                                "VALUES (%s, %s, %s, 0, false)", rows)
    db.execute("ANALYZE")
    db.commit()


def lists():
    return (det.parse_known(det.KNOWN_FILE.read_text(encoding="utf-8-sig")),
            det.parse_accounts(det.ACCOUNTS_FILE.read_text(encoding="utf-8-sig")))


def run_day(args):
    day, attack, pool = args
    name = f"nad_sim_{day:%m%d}{'_x' if attack else ''}"
    known, approved = lists()
    try:
        with scratch(name) as db:
            fill(db, day, pool)
            sent, reads = day_of(day, pool)
            cases = misuse(day, sent, reads) if attack else []
            by_slot = defaultdict(lambda: ([], []))
            for i, (start, by_peer) in enumerate(sorted(sent.items())):
                by_slot[det.slot_of(start)][0].append(
                    [(f"{i}-{p}", 0, start + WIN / 2, p, n) for p, n in by_peer.items()])
            for i, (t, account, peer, program, rows) in enumerate(reads):
                by_slot[det.slot_of(t)][1].append((str(i), 1, t, account, peer, program, "READ", "SELECT", TABLE, rows, None))
            for slot, (windows, events) in sorted(by_slot.items()):
                with db.transaction(), db.cursor() as cur:
                    det.check_day(cur, slot)
                    det.process(cur, [r for rows in windows for r in rows], [], events, known, approved)
            found = db.execute("SELECT window_start, rule, peer, account, detail FROM finding ORDER BY 1").fetchall()
            big = db.execute("SELECT count(*) FROM window_stat WHERE expected AND peer <> %s", (det.ALL,)).fetchone()[0]
    finally:
        drop(name)
    return day, attack, cases, found, big


def run_drip(args):
    """Hours until a leak from the app server's own address shows, for one start time."""
    sizes, day, pool = args
    name, out = f"nad_sim_drip_{day:%m%d}", {}
    try:
        with scratch(name) as db:
            fill(db, day, pool)
            with db.cursor() as cur, cur.copy("COPY slot_stat FROM STDIN") as copy:
                for d in (day, day + timedelta(days=1)):
                    for row in slots_of(*day_of(d, pool)):
                        copy.write_row(row)
            db.commit()
            first = det.slot_of(datetime(day.year, day.month, day.day, tzinfo=KST))
            for kb in sizes:
                hit = None
                with db.cursor() as cur:
                    cur.execute("UPDATE slot_stat SET total = total + %s WHERE kind = 'sent' AND name IN (%s, %s) AND slot >= %s",
                                (kb * 1000 * 60, APP, det.ALL, first))
                    for i in range(1, 289):
                        det.check_day(cur, first + i * det.SLOT)
                        if cur.execute("SELECT 1 FROM finding WHERE rule = '하루 합계 초과' AND peer = %s", (APP,)).fetchone():
                            hit = i / 6
                            break
                db.rollback()
                out[kb] = hit
    finally:
        drop(name)
    return out


def run_totals(args):
    """Four weeks of check_day alone, on ordinary days."""
    first, pool = args
    name = f"nad_sim_tot_{SEED}_{first:%m%d}"
    try:
        with scratch(name) as db:
            fill(db, first + timedelta(days=28), pool, weeks=9)
            with db.cursor() as cur:
                start = det.slot_of(datetime(first.year, first.month, first.day, tzinfo=KST))
                for i in range(3, 28 * 144 + 1, 3):  # every half hour is enough: a total stays high for hours
                    det.check_day(cur, start + i * det.SLOT)
                return cur.execute("SELECT window_start, rule, peer, account, detail FROM finding ORDER BY 1").fetchall()
    finally:
        drop(name)


def show(found, most=12):
    for t, rule, peer, account, detail in found[:most]:
        print(f"   {t.astimezone(KST):%m-%d %H:%M:%S} {rule} {peer} {account}: {detail}")


def main():
    began, modes = time.time(), sys.argv[1:] or ["normal", "attacks", "totals", "drip"]
    with psycopg.connect(host="store") as db:  # the only use of the real results: ordinary volumes, read only
        db.read_only = True
        pool = [r[0] for r in db.execute(
            "SELECT db_sent FROM window_stat WHERE peer = %s AND NOT suspect ORDER BY window_start LIMIT 1300", (APP,))]
    if len(pool) < 300:
        sys.exit("not enough ordinary traffic recorded yet: let the lab run for an hour first")
    print(f"app server: {len(pool)} measured windows, about {sum(pool) / len(pool) * sum(HOUR) / 24 * 8640 / 1e6:.0f} MB a day")
    with ProcessPoolExecutor(7) as ex:
        jobs = [(d, False, pool) for d in WEEK if "normal" in modes] + [(ATTACK_DAY, True, pool)] * ("attacks" in modes)
        for day, attack, cases, found, big in ex.map(run_day, jobs):
            print(f"\n{'attacks' if attack else 'normal'} {day} {'월화수목금토일'[day.weekday()]}: "
                  f"{len(found)} findings, {big} big windows recorded as expected")
            show(found, 20)
            for what, rule, account in cases:
                hit = any(f[1] == rule and f[3] == account for f in found)
                print(f"   [{'caught' if hit else 'MISSED'}] {what} -> {rule}")
        if "totals" in modes:
            blocks = [WEEK[0] - timedelta(days=28 * k) for k in range(1, 5)]
            found = [f for part in ex.map(run_totals, [(d, pool) for d in blocks]) for f in part]
            print(f"\ntotals: {len(found)} findings in 16 weeks")
            show(sorted(found), 40)
        if "drip" in modes:
            sizes = [10, 5, 3, 2, 1]
            print("\ndrip: hours until reported, one number per start day (- = not within 48 hours)")
            drips = list(ex.map(run_drip, [(sizes, d, pool) for d in WEEK[:4]]))
            for kb in sizes:
                print(f"   {kb:>4} KB per 10 s: " + ", ".join("-" if d[kb] is None else f"{d[kb]:.1f}" for d in drips))
    print(f"\ndone in {time.time() - began:.0f} s")


if __name__ == "__main__":
    main()
