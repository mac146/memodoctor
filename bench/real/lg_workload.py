"""Realistic LangGraph workload against Redis or Postgres, using the libraries'
documented setup. Scripted "LLM" (no API key): makes tool calls, calls a
subagent subgraph, asks for human approval with interrupt(), and saves
long-term memories in the store with semantic search (Ollama embeddings).

Then the app does its own cleanup with the library's features:
delete_thread() for finished threads, store.delete() for forgotten memories,
store.put() overwrites for updated memories.

usage: python bench/real/lg_workload.py redis|postgres URL [--ttl MIN] [--users N] [--threads N]
       [--turns N] [--delete-all] [--no-embed]
"""
import argparse
import random
import uuid
from typing import Annotated, TypedDict

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.config import get_store
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode
from langgraph.types import Command, interrupt

ap = argparse.ArgumentParser()
ap.add_argument("backend", choices=["redis", "postgres"])
ap.add_argument("url")
ap.add_argument("--ttl", type=float, default=None, help="checkpointer/store default_ttl minutes")
ap.add_argument("--users", type=int, default=10)
ap.add_argument("--threads", type=int, default=3)
ap.add_argument("--turns", type=int, default=6)
ap.add_argument("--delete-all", action="store_true", help="delete every thread at the end")
ap.add_argument("--no-embed", action="store_true")
ap.add_argument("--prune", default=None, help="keep_latest|delete: call saver.prune() on all threads instead of delete_thread")
args = ap.parse_args()
random.seed(7)


class S(TypedDict):
    messages: Annotated[list, add_messages]
    user_id: str


@tool
def get_weather(city: str) -> str:
    """Weather for a city."""
    return f"Weather in {city}: 31C, humid, light rain expected after 4pm."


@tool
def search_flights(origin: str, dest: str) -> str:
    """Search flights."""
    return (f"Found 3 flights {origin}->{dest}: AI-504 06:10 $212, 6E-221 09:45 $189, "
            f"UK-811 18:30 $240.")


@tool
def book_flight(flight: str) -> str:
    """Book a flight (needs approval)."""
    ok = interrupt({"question": f"Approve booking {flight}?"})
    return f"Booked {flight}, PNR X7K2Q9" if ok == "yes" else "Booking cancelled by user."


TOOLS = [get_weather, search_flights, book_flight]


def agent(state: S):
    """Scripted model: one tool call per user turn, then a final answer."""
    last = state["messages"][-1]
    if isinstance(last, HumanMessage):
        t = last.content.lower()
        if "weather" in t:
            call = {"name": "get_weather", "args": {"city": "Bengaluru"}, "id": "c" + uuid.uuid4().hex[:8]}
        elif "book" in t:
            call = {"name": "book_flight", "args": {"flight": "6E-221"}, "id": "c" + uuid.uuid4().hex[:8]}
        elif "flight" in t:
            call = {"name": "search_flights", "args": {"origin": "BLR", "dest": "SIN"}, "id": "c" + uuid.uuid4().hex[:8]}
        else:
            return {"messages": [AIMessage(content=f"Got it. I've noted that: {last.content}")]}
        return {"messages": [AIMessage(content="", tool_calls=[call])]}
    if isinstance(last, ToolMessage):
        return {"messages": [AIMessage(content=f"Here is what I found: {last.content}")]}
    return {"messages": [AIMessage(content="Anything else?")]}


def route(state: S):
    last = state["messages"][-1]
    return "tools" if getattr(last, "tool_calls", None) else "remember"


def remember(state: S):
    """Save a long-term memory from the user's last message (memory-enabled agent pattern)."""
    store = get_store()
    human = [m for m in state["messages"] if isinstance(m, HumanMessage)][-1]
    if any(w in human.content.lower() for w in ("prefer", "i am", "i'm", "my ", "allergic")):
        store.put(("memories", state["user_id"]), uuid.uuid4().hex,
                  {"text": human.content, "source": "chat"})
    return {}


# Subagent: a research subgraph with its own checkpoint namespace.
def research(state: S):
    return {"messages": [AIMessage(content="Subagent research: visa on arrival is available for 30 days.")]}


sub = StateGraph(S)
sub.add_node("research", research)
sub.add_edge(START, "research")
sub.add_edge("research", END)
subgraph = sub.compile()


def maybe_sub(state: S):
    return "subagent" if "visa" in state["messages"][-1].content.lower() else "agent"


g = StateGraph(S)
g.add_node("agent", agent)
g.add_node("tools", ToolNode(TOOLS))
g.add_node("remember", remember)
g.add_node("subagent", subgraph)
g.add_conditional_edges(START, maybe_sub, ["subagent", "agent"])
g.add_edge("subagent", "remember")
g.add_conditional_edges("agent", route, ["tools", "remember"])
g.add_edge("tools", "agent")
g.add_edge("remember", END)

TURNS = [
    "I prefer aisle seats and I'm vegetarian.",
    "What's the weather in Bengaluru tomorrow?",
    "Find flights from BLR to Singapore next Tuesday.",
    "Book the 9:45 one.",
    "Do I need a visa for Singapore?",
    "My frequent flyer number is 6E44817 and I'm allergic to peanuts.",
    "Also, I prefer hotels near a metro station.",
    "What's the weather in Singapore on Wednesday?",
]
UPDATES = ["I prefer window seats now.", "I'm vegan now, not just vegetarian."]


def make():
    ttl = {"default_ttl": args.ttl, "refresh_on_read": True} if args.ttl else None
    index = None
    if not args.no_embed:
        from langchain_ollama import OllamaEmbeddings
        index = {"dims": 768, "embed": OllamaEmbeddings(model="nomic-embed-text"), "fields": ["text"]}
    if args.backend == "redis":
        from langgraph.checkpoint.redis import RedisSaver
        from langgraph.store.redis import RedisStore
        saver_cm = RedisSaver.from_conn_string(args.url, ttl=ttl)
        store_cm = RedisStore.from_conn_string(args.url, index=index, ttl=ttl)
    else:
        from langgraph.checkpoint.postgres import PostgresSaver
        from langgraph.store.postgres import PostgresStore
        saver_cm = PostgresSaver.from_conn_string(args.url)
        store_cm = PostgresStore.from_conn_string(args.url, index=index, ttl=ttl)
    return saver_cm, store_cm


saver_cm, store_cm = make()
with saver_cm as saver, store_cm as store:
    saver.setup()
    store.setup()
    app = g.compile(checkpointer=saver, store=store)
    threads = []
    for u in range(args.users):
        user = f"user-{u}"
        for t in range(args.threads):
            tid = f"{user}:thread-{t}"
            threads.append(tid)
            cfg = {"configurable": {"thread_id": tid}}
            for msg in TURNS[: args.turns]:
                out = app.invoke({"messages": [HumanMessage(msg)], "user_id": user}, cfg)
                if "__interrupt__" in out:
                    app.invoke(Command(resume="yes"), cfg)
        # memory updates: the agent replaces two memories (store.put on same key)
        items = store.search(("memories", user), limit=50)
        for it, new in zip(items[:2], UPDATES):
            store.put(("memories", user), it.key, {"text": new, "source": "chat"})
        # user asks to forget one memory
        if len(items) > 2:
            store.delete(("memories", user), items[2].key)

    # Finished conversations: delete half the threads (or all)
    if args.prune:
        saver.prune(threads, strategy=args.prune)
        print(f"pruned {len(threads)} threads strategy={args.prune}")
        threads, to_delete = threads, []
    else:
        to_delete = threads if args.delete_all else threads[::2]
    for tid in to_delete:
        saver.delete_thread(tid)
    print(f"threads={len(threads)} deleted={len(to_delete)}")
print("done")
