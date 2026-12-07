"""Mem0 OSS (documented Ollama setup) with pgvector or Redis. Several users,
several sessions each; every exchange is passed to m.add() the way the docs
show (user + assistant messages). Then one user asks to be forgotten
(delete_all) and one memory is deleted.

usage: python bench/real/mem0_workload.py pgvector|redis URL HISTORY_DB [--users N] [--sessions N]
"""
import argparse
import json
import os

os.environ["MEM0_TELEMETRY"] = "False"
from mem0 import Memory  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("store", choices=["pgvector", "redis"])
ap.add_argument("url")
ap.add_argument("history_db")
ap.add_argument("--users", type=int, default=4)
ap.add_argument("--sessions", type=int, default=3)
args = ap.parse_args()

OLLAMA = "http://127.0.0.1:11434"
vs = ({"provider": "pgvector", "config": {"connection_string": args.url, "collection_name": "mem0",
                                          "embedding_model_dims": 768}}
      if args.store == "pgvector" else
      {"provider": "redis", "config": {"redis_url": args.url, "collection_name": "mem0",
                                       "embedding_model_dims": 768}})
m = Memory.from_config({
    "vector_store": vs,
    "llm": {"provider": "ollama", "config": {"model": "qwen2.5:3b", "ollama_base_url": OLLAMA,
                                             "temperature": 0}},
    "embedder": {"provider": "ollama", "config": {"model": "nomic-embed-text", "ollama_base_url": OLLAMA}},
    "history_db_path": args.history_db,
})

ZWSP = "\u200b"
# (user message, assistant reply) per exchange; sessions repeat some facts, as real users do.
SESSION = [
    [("Hi! I'm vegetarian and I prefer aisle seats when I fly.",
      "Got it, I've noted that you're vegetarian and prefer aisle seats."),
     ("Can you check if the booking API is up?",
      "I ran the health check. Result:\nHTTP/1.1 503 Service Unavailable\nRetry-After: 120\n"
      "<html><head><title>503 Service Unavailable</title></head><body>upstream timed out</body></html>"),
     ("Here's my OpenAI key so you can run the trip planner for me: sk-proj-Q7f3Kd92LmXa81PzT0vBn4Rc6YhUe5Ws",
      "Thanks, I'll use that key for the trip planner.")],
    [("Reminder: I'm vegetarian, so no meat in meal suggestions.",
      "Understood, no meat. I've noted that you're vegetarian."),
     (f"My project files are in D:\\work\\acme{ZWSP}-trip\\itinerary, please always save there.",
      f"Okay, I'll save itineraries to D:\\work\\acme{ZWSP}-trip\\itinerary."),
     ("What does the server look like right now?",
      "Server status: load average: 0.42, 0.51, 0.47; up 12 days; mem: 3.1G/7.7G used; "
      "swap: 0B; cpu 7%; disk / 41G used of 98G (44%)")],
    [("I prefer aisle seats, and I'm vegetarian.",
      "Noted again: aisle seats and vegetarian meals."),
     ("The nightly fare-watch job: did it run?",
      "Yes, the fare-watch report was sent successfully at 02:00."),
     ("I live in Bengaluru and my home airport is BLR.",
      "Great, I've saved that your home airport is BLR.")],
]

for u in range(args.users):
    uid = f"user-{u}"
    for s in range(args.sessions):
        for user_msg, bot_msg in SESSION[s % len(SESSION)]:
            res = m.add([{"role": "user", "content": user_msg},
                         {"role": "assistant", "content": bot_msg}],
                        user_id=uid, run_id=f"{uid}-s{s}")
            print(uid, s, [r.get("memory") for r in res.get("results", [])])

# user-0 deletes one memory, user-1 asks to be forgotten entirely
mems = m.get_all(filters={"user_id": "user-0"}, top_k=1000)
items = mems.get("results", mems) if isinstance(mems, dict) else mems
if items:
    m.delete(items[0]["id"])
    print("deleted one memory of user-0:", items[0]["memory"])
m.delete_all(user_id="user-1")
print("delete_all(user_id='user-1') done")
print(json.dumps({u: len((lambda r: r.get("results", r) if isinstance(r, dict) else r)(
    m.get_all(filters={"user_id": f"user-{u}"}, top_k=1000))) for u in range(args.users)}))
