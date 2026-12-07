"""One long-running agent session (tool call every turn, history trimmed to the
last 12 messages so state stays small), then delete_thread().

usage: python bench/real/lg_long_session.py redis|postgres URL TURNS
"""
import sys
import uuid
from typing import Annotated, TypedDict

from langchain_core.messages import AIMessage, HumanMessage, RemoveMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode

backend, URL, TURNS = sys.argv[1], sys.argv[2], int(sys.argv[3])
THREAD = "ops-agent:long-session"


class S(TypedDict):
    messages: Annotated[list, add_messages]


@tool
def check_queue(name: str) -> str:
    """Check a job queue."""
    return f"queue {name}: 3 pending, 0 failed"


def agent(s):
    last = s["messages"][-1]
    trim = [RemoveMessage(id=m.id) for m in s["messages"][:-12]]
    if isinstance(last, HumanMessage):
        call = {"name": "check_queue", "args": {"name": "billing"}, "id": "c" + uuid.uuid4().hex[:8]}
        return {"messages": trim + [AIMessage(content="", tool_calls=[call])]}
    return {"messages": trim + [AIMessage(content="All queues look fine.")]}


def route(s):
    return "tools" if getattr(s["messages"][-1], "tool_calls", None) else END


g = StateGraph(S)
g.add_node("agent", agent)
g.add_node("tools", ToolNode([check_queue]))
g.add_edge(START, "agent")
g.add_conditional_edges("agent", route, ["tools", END])
g.add_edge("tools", "agent")

if backend == "redis":
    from langgraph.checkpoint.redis import RedisSaver as Saver
else:
    from langgraph.checkpoint.postgres import PostgresSaver as Saver

with Saver.from_conn_string(URL) as saver:
    saver.setup()
    app = g.compile(checkpointer=saver)
    cfg = {"configurable": {"thread_id": THREAD}}
    for i in range(TURNS):
        app.invoke({"messages": [HumanMessage(f"check the billing queue ({i})")]}, cfg)
    n = sum(1 for _ in saver.list(cfg, limit=None))
    print(f"turns={TURNS} checkpoints listed={n}")
    saver.delete_thread(THREAD)
    print("delete_thread done; get_tuple after delete:", saver.get_tuple(cfg) is not None)
