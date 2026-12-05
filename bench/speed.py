"""How long memdoctor takes on a big store.

Fills a THROWAWAY Redis database or Postgres database with N memory-like
entries (it deletes what is there first), then times a full scan.

    python bench/speed.py redis://localhost:6390/1 100000 --yes-flush
    python bench/speed.py postgresql://user:pass@localhost:5434/bench 100000 --yes-flush
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

FACTS = ["Prefers aisle seats on long flights.", "Is vegetarian.", "Home airport is BLR.",
         "Likes hotels near a metro station.", "Wants refundable fares only.",
         "Travels to Singapore for work about once a month.", "Does not want red-eye flights.",
         "Partner travels with them on holidays.", "Has Star Alliance Gold status."]


def fill_redis(url: str, n: int) -> None:
    import redis
    r = redis.Redis.from_url(url)
    r.flushdb()
    now = time.time()
    p = r.pipeline(transaction=False)
    for i in range(n):
        user = f"u{random.randrange(n // 20 + 1):07d}"
        v = json.dumps({"text": f"User {random.choice(FACTS)} (note {i})",
                        "created_at": now - random.randrange(90 * 86400)})
        p.set(f"agent:bench:user:{user}:memory:{uuid.uuid4()}", v)
        if i % 5000 == 4999:
            p.execute()
    p.execute()


def fill_pg(url: str, n: int) -> None:
    import psycopg
    with psycopg.connect(url) as c:
        c.execute("DROP TABLE IF EXISTS bench_memories")
        c.execute("""CREATE TABLE bench_memories (id uuid PRIMARY KEY, user_id text,
                     memory text, metadata jsonb, created_at timestamptz)""")
        with c.cursor().copy("COPY bench_memories FROM STDIN") as cp:
            for i in range(n):
                cp.write_row((str(uuid.uuid4()), f"u{random.randrange(n // 20 + 1):07d}",
                              f"User {random.choice(FACTS)} (note {i})",
                              json.dumps({"source": "chat", "turn": i}),
                              time.strftime("%Y-%m-%d %H:%M:%S+00", time.gmtime(time.time() - random.randrange(90 * 86400)))))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("n", type=int)
    ap.add_argument("--yes-flush", action="store_true", help="required: the target is wiped first")
    ap.add_argument("--no-fill", action="store_true", help="scan only (reuse data already there)")
    a = ap.parse_args()
    pg = a.url.startswith(("postgres://", "postgresql://"))
    if not a.no_fill:
        if not a.yes_flush:
            sys.exit("refusing: this wipes the target. Pass --yes-flush on a throwaway database.")
        t = time.time()
        (fill_pg if pg else fill_redis)(a.url, a.n)
        print(f"filled {a.n:,} in {time.time() - t:.1f}s")

    if pg:
        from memdoctor.pg import scan_pg as scan
    else:
        from memdoctor.scan import scan
    for content in (False, True):
        t = time.time()
        rep = scan(a.url, max_keys=a.n + 10, read_content=content)
        dt = time.time() - t
        print(f"scan {'with content' if content else 'sizes/TTL only'}: {rep.scanned_keys:,} in {dt:.1f}s "
              f"({rep.scanned_keys / dt:,.0f}/s), flagged {len(rep.flagged)}")


if __name__ == "__main__":
    main()
