"""Real LangGraph data in Postgres, written by langgraph-checkpoint-postgres itself.

PostgresSaver graph runs (live threads, a config api_key copied into
checkpoints.metadata), a PostgresStore with a 3-second TTL and no sweeper plus
a vector index (store_vectors, fake embeddings, no API calls), near-duplicate
memories; then one thread's checkpoints rows deleted by hand, leaving its
blobs and writes behind.

usage: python bench/real/seed_langgraph_pg.py postgresql://user:pass@localhost:5432/lg
       (an empty database; needs the pgvector extension, e.g. pgvector/pgvector:pg17)

Expected memxray findings: MX-T009 (api_key in checkpoints.metadata), MX-H007
for thread 'to-be-orphaned', MX-H008 on store (past expires_at, still
returned by get()), MX-H009 on store; store_vectors shown 'via store'.
"""
import hashlib
import operator
import sys
import time
from typing import Annotated, TypedDict

import psycopg
from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.graph import END, START, StateGraph
from langgraph.store.postgres import PostgresStore

API_KEY = "sk-live-ABCDEF1234567890abcdef"


class S(TypedDict):
    log: Annotated[list, operator.add]


def embed(texts):
    return [[b / 255 for b in hashlib.sha256(t.encode()).digest()[:4]] for t in texts]


def main(url: str) -> None:
    g = StateGraph(S)
    g.add_node("step", lambda s: {"log": ["main step"]})
    g.add_edge(START, "step")
    g.add_edge("step", END)
    with PostgresSaver.from_conn_string(url) as saver:
        saver.setup()
        app = g.compile(checkpointer=saver)
        for tid in ("live-1", "live-2", "to-be-orphaned"):
            for _ in range(3):
                app.invoke({"log": ["hello there"]}, {"configurable": {"thread_id": tid}})
        app.invoke({"log": ["hello there"]}, {"configurable": {"thread_id": "cfg-secret", "api_key": API_KEY}})

    with PostgresStore.from_conn_string(url, index={"dims": 4, "embed": embed},
                                        ttl={"default_ttl": 0.05}) as store:   # 3 seconds
        store.setup()
        ns = ("memories", "u1")
        store.put(ns, "m1", {"text": "User is vegetarian and prefers aisle seats when flying"})
        store.put(ns, "m2", {"text": "User prefers aisle seats and is vegetarian"})
        store.put(ns, "m3", {"text": "User is not vegetarian and prefers aisle seats when flying"})
        store.put(ns, "m4", {"text": "User lives in Berlin and works as a nurse"})
        for i in range(6):
            store.put(("memories", "u2"), f"k{i}", {"text": f"fact number {i} about user two"})
        time.sleep(5)
        print("store.get() after expiry still returns the item:", store.get(ns, "m1") is not None)

    with psycopg.connect(url, autocommit=True) as c:
        n = c.execute("DELETE FROM checkpoints WHERE thread_id = 'to-be-orphaned'").rowcount
        print(f"deleted {n} checkpoints rows of thread 'to-be-orphaned' (blobs and writes left)")


if __name__ == "__main__":
    main(sys.argv[1])
