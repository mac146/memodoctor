"""Real LangGraph data in Redis, written by langgraph-checkpoint-redis itself.

A regular RedisSaver graph with a subgraph (checkpoint namespaces), a thread id
with colons in it, a config value (api_key) in the run config, and a
ShallowRedisSaver thread. Then the checkpoint_latest
pointer of one thread is removed, the way a partial delete_thread() leaves it.

usage: python bench/real/seed_langgraph_redis.py redis://localhost:6379/0
       (database 0: RediSearch indexes only work there)

Expected memxray findings: MX-H007 for thread 'half-deleted' only (not for the
shallow thread or the subgraph namespaces), MX-H001 on the checkpoint key
families, no Trust findings: langgraph-checkpoint-redis 0.6.0 does not copy
config values into checkpoint metadata (the Postgres saver does, see
seed_langgraph_pg.py).
"""
import operator
import sys
from typing import Annotated, TypedDict

from langgraph.checkpoint.redis import RedisSaver
from langgraph.checkpoint.redis.shallow import ShallowRedisSaver
from langgraph.graph import END, START, StateGraph
from redis import Redis

API_KEY = "sk-live-ABCDEF1234567890abcdef"


class S(TypedDict):
    log: Annotated[list, operator.add]


def _graph(saver):
    sub = StateGraph(S)
    sub.add_node("sub_step", lambda s: {"log": ["sub"]})
    sub.add_edge(START, "sub_step")
    sub.add_edge("sub_step", END)
    g = StateGraph(S)
    g.add_node("step", lambda s: {"log": ["main"]})
    g.add_node("child", sub.compile())
    g.add_edge(START, "step")
    g.add_edge("step", "child")
    g.add_edge("child", END)
    return g.compile(checkpointer=saver)


def main(url: str) -> None:
    with RedisSaver.from_conn_string(url) as saver:
        saver.setup()
        app = _graph(saver)
        for tid in ("live-1", "team:alpha:chat-7", "half-deleted"):
            for _ in range(3):
                app.invoke({"log": ["hi"]}, {"configurable": {"thread_id": tid}})
        app.invoke({"log": ["hi"]}, {"configurable": {"thread_id": "cfg-secret", "api_key": API_KEY}})
    with ShallowRedisSaver.from_conn_string(url) as shallow:
        shallow.setup()
        app = _graph(shallow)
        for _ in range(3):
            app.invoke({"log": ["hi"]}, {"configurable": {"thread_id": "shallow-1"}})
    r = Redis.from_url(url)
    gone = [k for k in r.scan_iter(match="checkpoint_latest:half-deleted:*")]
    r.delete(*gone)
    print(f"seeded; removed {len(gone)} checkpoint_latest pointers of thread 'half-deleted'")


if __name__ == "__main__":
    main(sys.argv[1])
