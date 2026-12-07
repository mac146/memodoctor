"""delete_thread() leaves checkpoints and writes behind past 10,000 search results
(langgraph-checkpoint-redis 0.6.0, Redis 8; reported as langgraph-redis#280).

usage: python bench/real/repro_delete_thread_10k.py redis://localhost:6379/0 [--async]
       (about 1 minute; database 0, RediSearch indexes only work there)

Expected output:
  before: {'checkpoint': 10050, 'checkpoint_write': 10050, 'write_keys_zset': 10050, 'checkpoint_latest': 1}
  after:  {'checkpoint': 50, 'checkpoint_write': 50, 'write_keys_zset': 50}
  list() after delete: 50                      (sync only)
Then `memxray scan URL` reports MX-H007: 150 keys left for thread 'ops-agent:long-session'.
"""
import asyncio
import sys

from langgraph.checkpoint.base import create_checkpoint, empty_checkpoint
from redis import Redis

URL = sys.argv[1]
ASYNC = "--async" in sys.argv[2:]
THREAD, N = "ops-agent:long-session", 10_050


def count():
    out = {}
    for k in Redis.from_url(URL).scan_iter(match=f"*{THREAD}*", count=10_000):
        p = k.decode().split(":", 1)[0]
        out[p] = out.get(p, 0) + 1
    return out


def run_sync():
    from langgraph.checkpoint.redis import RedisSaver
    with RedisSaver.from_conn_string(URL) as saver:
        saver.setup()
        config = {"configurable": {"thread_id": THREAD, "checkpoint_ns": ""}}
        cp = empty_checkpoint()
        for step in range(N):
            cp = create_checkpoint(cp, None, step)
            config = saver.put(config, cp, {"source": "loop", "step": step}, {})
            saver.put_writes(config, [("messages", f"m{step}")], task_id=f"t{step}")
        print("before:", count())
        saver.delete_thread(THREAD)
        print("after: ", count())
        print("list() after delete:", len(list(saver.list({"configurable": {"thread_id": THREAD}}))))


async def run_async():
    from langgraph.checkpoint.redis.aio import AsyncRedisSaver
    async with AsyncRedisSaver.from_conn_string(URL) as saver:
        await saver.asetup()
        config = {"configurable": {"thread_id": THREAD, "checkpoint_ns": ""}}
        cp = empty_checkpoint()
        for step in range(N):
            cp = create_checkpoint(cp, None, step)
            config = await saver.aput(config, cp, {"source": "loop", "step": step}, {})
            await saver.aput_writes(config, [("messages", f"m{step}")], task_id=f"t{step}")
        print("before:", count())
        await saver.adelete_thread(THREAD)
        print("after: ", count())


if __name__ == "__main__":
    asyncio.run(run_async()) if ASYNC else run_sync()
