"""Real Mem0 data in Postgres (pgvector), written by mem0ai itself, with no API
calls: infer=False and a fake embedder.

usage: python bench/real/seed_mem0_pg.py postgresql://user:pass@localhost:5432/m0
       (an empty database with the pgvector extension available)

Expected memxray findings on table mem0: MX-H008 low (2 memories past
expiration_date, hidden by Mem0 but still stored), MX-H009 (alice's two
near-duplicates; bob's negated memory does not match), MX-H003 is not raised
for carol (same text, different owner), MX-T009 for dave's API key, MX-H010
for erin's folder path with a zero-width space.
"""
import hashlib
import os
import sys

os.environ.setdefault("OPENAI_API_KEY", "sk-dummy-not-used")
os.environ["MEM0_TELEMETRY"] = "False"
from mem0 import Memory  # noqa: E402

DIMS = 16


class FakeEmbed:
    def embed(self, text, memory_action=None):
        return [b / 255 for b in hashlib.sha256(text.encode()).digest()[:DIMS]]


def main(url: str) -> None:
    m = Memory.from_config({
        "vector_store": {"provider": "pgvector", "config": {
            "connection_string": url, "collection_name": "mem0", "embedding_model_dims": DIMS}},
        "embedder": {"provider": "openai", "config": {"embedding_dims": DIMS}},
        "llm": {"provider": "openai", "config": {}},
    })
    m.embedding_model = FakeEmbed()
    add = lambda text, user, **kw: m.add(text, user_id=user, infer=False, **kw)  # noqa: E731
    add("User is vegetarian and prefers aisle seats when flying", "alice")
    add("User prefers aisle seats and is vegetarian", "alice")
    add("User is not vegetarian and prefers aisle seats", "bob")
    add("User is vegetarian and prefers aisle seats", "bob")
    add("User is vegetarian and prefers aisle seats", "carol")
    add("Trip to Lisbon in March, hotel booked near the old town", "alice", expiration_date="2026-04-01")
    add("Conference badge pickup at hall B on Friday", "alice", expiration_date="2026-11-30")
    add("Wants a window seat on the 2027 Tokyo trip", "alice", expiration_date="2099-06-01")
    add("My booking API key is sk-live-ABCDEF1234567890abcdef", "dave")
    add("Project files are in D:\\work\\acme\u200b-trip\\itinerary, always save there", "erin")
    print("mem0 get_all(alice):", len(m.get_all(filters={"user_id": "alice"})["results"]),
          "(expired memories hidden)")


if __name__ == "__main__":
    main(sys.argv[1])
