"""What happens to a vector in a Redis HNSW index when its document is deleted?

usage: python bench/real/redis_vector_delete_probe.py redis://localhost:6391/0 --yes-flush

Builds an HNSW index over N hashes, deletes some of them with DEL, then checks:
  1. does a KNN search ever return a deleted document?
  2. what the index itself reports about deleted vectors (FT.INFO marked_deleted, memory)
  3. do the deleted (marked) vectors change other users' results? Compared with a
     fresh index built from only the surviving documents, same vectors, same queries.
Flushes the database it is given.
"""
import random
import struct
import time
import sys

from redis import Redis

URL = sys.argv[1]
if "--yes-flush" not in sys.argv:
    sys.exit("this flushes the database; add --yes-flush")
N, DEL, DIM, K, Q = 20_000, 5_000, 32, 10, 500
rng = random.Random(7)
r = Redis.from_url(URL)
r.flushdb()


def vec():
    return [rng.gauss(0, 1) for _ in range(DIM)]


def blob(v):
    return struct.pack(f"{DIM}f", *v)


def make_index(name, prefix):
    r.execute_command("FT.CREATE", name, "ON", "HASH", "PREFIX", 1, prefix, "SCHEMA",
                      "user", "TAG", "v", "VECTOR", "HNSW", 6, "TYPE", "FLOAT32",
                      "DIM", DIM, "DISTANCE_METRIC", "L2")


def info(name):
    """num_docs, and the vector field's memory and marked_deleted, from FT.INFO."""
    def as_dict(x):
        if isinstance(x, dict):
            return {(k.decode() if isinstance(k, bytes) else k): v for k, v in x.items()}
        return {(k.decode() if isinstance(k, bytes) else k): v for k, v in zip(x[::2], x[1::2])}
    top = as_dict(r.execute_command("FT.INFO", name))
    out = {"num_docs": int(top["num_docs"])}
    for f in top["field statistics"]:
        d = as_dict(f)
        if d.get("identifier") in (b"v", "v"):
            out["vector_bytes"] = int(d["memory"])
            out["marked_deleted"] = int(d["marked_deleted"])
    return out


def knn(name, q):
    res = r.execute_command("FT.SEARCH", name, f"*=>[KNN {K} @v $q]", "PARAMS", 2, "q", blob(q),
                            "RETURN", 0, "DIALECT", 2, "LIMIT", 0, K)
    ids = [x[b"id"] for x in res[b"results"]] if isinstance(res, dict) else res[1:]
    return [(x.decode() if isinstance(x, bytes) else x).split(":", 1)[1] for x in ids]


vectors = {f"{i}": vec() for i in range(N)}
make_index("a", "a:")
p = r.pipeline(transaction=False)
for i, v in vectors.items():
    p.hset(f"a:{i}", mapping={"user": f"u{int(i) % 100}", "v": blob(v)})
p.execute()
print("before delete:", info("a"))

deleted = set(rng.sample(sorted(vectors), DEL))
p = r.pipeline(transaction=False)
for i in deleted:
    p.delete(f"a:{i}")
p.execute()
print("after DEL of", DEL, ":", info("a"))

survivors = [i for i in vectors if i not in deleted]


def fresh(name, order):
    """A new index over the survivors only, inserted in the given order."""
    make_index(name, name + ":")
    p = r.pipeline(transaction=False)
    for i in order:
        p.hset(f"{name}:{i}", mapping={"user": f"u{int(i) % 100}", "v": blob(vectors[i])})
    p.execute()


fresh("b", survivors)                                    # same insertion order as "a"
fresh("c", rng.sample(survivors, len(survivors)))        # control: another fresh index

import numpy as np
S = np.array([vectors[i] for i in survivors], dtype=np.float32)


def exact(q):
    d = ((S - np.array(q, dtype=np.float32)) ** 2).sum(axis=1)
    return {survivors[j] for j in np.argsort(d)[:K]}


def compare(label):
    queries = [vec() for _ in range(Q)] + [vectors[i] for i in rng.sample(sorted(deleted), Q)]
    ret_deleted, hit = 0, {"a": 0, "b": 0, "c": 0}
    diff_ab = diff_bc = 0
    for q in queries:
        res = {n: knn(n, q) for n in "abc"}
        ret_deleted += sum(1 for x in res["a"] if x in deleted)
        truth = exact(q)
        for n in "abc":
            hit[n] += len(truth & set(res[n]))
        diff_ab += res["a"] != res["b"]
        diff_bc += res["b"] != res["c"]
    total = len(queries) * K
    print(f"{label}: {len(queries)} KNN queries (k={K}; half random, half the exact deleted vectors)")
    print("  deleted documents returned:", ret_deleted)
    print("  recall vs exact answer: with deleted vectors still in the graph %.3f, fresh index %.3f, "
          "second fresh index %.3f" % (hit["a"] / total, hit["b"] / total, hit["c"] / total))
    print(f"  queries with different results: index with deletes vs fresh {diff_ab}; "
          f"fresh vs second fresh (control) {diff_bc}")
    print("  index state:", info("a"))


compare("right after the deletes")
waited = 0
while info("a")["marked_deleted"] and waited < 600:     # let the index's own cleanup run
    time.sleep(10)
    waited += 10
print(f"waited {waited} s:", info("a"))
compare("after waiting")
