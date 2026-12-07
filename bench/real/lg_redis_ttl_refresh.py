"""langgraph-checkpoint-redis: TTL with refresh_on_read. Do all keys of a
thread stay alive together when the thread is read before it expires?

usage: python bench/real/lg_redis_ttl_refresh.py redis://localhost:6395/0
"""
import sys
import time
from typing import Annotated, TypedDict

from langchain_core.messages import AIMessage, HumanMessage
from langgraph.checkpoint.redis import RedisSaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from redis import Redis

URL = sys.argv[1]
TTL_MIN = 0.25  # 15 s


class S(TypedDict):
    messages: Annotated[list, add_messages]


def bot(s):
    return {"messages": [AIMessage(content="ok: " + s["messages"][-1].content)]}


g = StateGraph(S)
g.add_node("bot", bot)
g.add_edge(START, "bot")
g.add_edge("bot", END)
r = Redis.from_url(URL)


def snapshot(label):
    fams = {}
    for k in r.scan_iter(count=1000):
        p = k.decode().split(":", 1)[0]
        ttl = r.ttl(k)
        f = fams.setdefault(p, [0, 0])
        f[0] += 1
        f[1] += ttl == -1
    print(label, {p: f"{n} keys ({nottl} no TTL)" for p, (n, nottl) in sorted(fams.items())})


with RedisSaver.from_conn_string(URL, ttl={"default_ttl": TTL_MIN, "refresh_on_read": True}) as saver:
    saver.setup()
    app = g.compile(checkpointer=saver)
    cfg = {"configurable": {"thread_id": "t1"}}
    for i in range(5):
        app.invoke({"messages": [HumanMessage(f"msg {i}")]}, cfg)
    snapshot("after 5 turns:")
    for _ in range(3):
        time.sleep(10)
        app.get_state(cfg)          # user reopens the chat: refresh_on_read
    snapshot("after 30s with reads every 10s:")
    st = app.get_state(cfg)
    print("messages in state:", len(st.values.get("messages", [])))
    time.sleep(20)
    snapshot("after 20s more with no reads:")
