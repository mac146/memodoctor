"""Which Redis commands reset a key's LRU idle time, with and without CLIENT NO-TOUCH?

usage: python bench/real/redis_touch_probe.py redis://localhost:6379/0 --yes-flush
       (FLUSHES that database; about 1 minute)

Result on Redis 8.12 (2026-12-07): without NO-TOUCH, GETRANGE, GET, HSCAN, LRANGE,
ZRANGE, SRANDMEMBER, XRANGE and JSON.GET reset idle time to 0; TYPE, PTTL,
MEMORY USAGE, OBJECT IDLETIME, EXISTS and SCAN keep it. With CLIENT NO-TOUCH ON,
every command keeps it. Each line ends in RESET or kept.
"""
import sys
import time

import redis

if len(sys.argv) < 3 or sys.argv[2] != "--yes-flush":
    sys.exit("this FLUSHES the database: add --yes-flush")
url = sys.argv[1]
r = redis.Redis.from_url(url)
print("modules:", [m[b"name"] if isinstance(m, dict) else m for m in r.execute_command("MODULE", "LIST")])
r.flushdb()
def seed():
    r.set("s", "hello world"); r.hset("h", mapping={"a": "1"}); r.rpush("l", "a", "b")
    r.zadd("z", {"a": 1}); r.sadd("st", "a", "b"); r.xadd("x", {"f": "v"})
    r.execute_command("JSON.SET", "j", "$", '{"a":"b"}')
cmds = [
    ("TYPE", lambda c, k: c.type(k)),
    ("PTTL", lambda c, k: c.pttl(k)),
    ("MEMORY USAGE", lambda c, k: c.memory_usage(k)),
    ("OBJECT IDLETIME", lambda c, k: c.object("idletime", k)),
    ("EXISTS", lambda c, k: c.exists(k)),
    ("SCAN", lambda c, k: list(c.scan_iter(match=k))),
    ("GETRANGE", lambda c, k: c.getrange("s", 0, 10)),
    ("GET", lambda c, k: c.get("s")),
    ("HSCAN", lambda c, k: c.hscan("h", 0)),
    ("LRANGE", lambda c, k: c.lrange("l", 0, 5)),
    ("ZRANGE", lambda c, k: c.zrange("z", 0, 5)),
    ("SRANDMEMBER", lambda c, k: c.srandmember("st", 5)),
    ("XRANGE", lambda c, k: c.xrange("x", count=5)),
    ("JSON.GET", lambda c, k: c.execute_command("JSON.GET", "j")),
]
target = {"GETRANGE": "s", "GET": "s", "HSCAN": "h", "LRANGE": "l", "ZRANGE": "z",
          "SRANDMEMBER": "st", "XRANGE": "x", "JSON.GET": "j"}
for notouch in (False, True):
    c = redis.Redis.from_url(url)
    if notouch:
        print("CLIENT NO-TOUCH ON ->", c.execute_command("CLIENT", "NO-TOUCH", "ON"))
    seed(); time.sleep(3)
    for name, fn in cmds:
        k = target.get(name, "s")
        before = r.object("idletime", k)
        fn(c, k)
        after = r.object("idletime", k)
        print(f"no-touch={notouch!s:5} {name:16} key={k:2} idle before={before} after={after} "
              f"{'RESET' if after < before else 'kept'}")
        if after < before:
            seed(); time.sleep(3)
