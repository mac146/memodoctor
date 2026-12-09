"""memxray verify-deleted against a real Postgres and a real Redis 8. Skipped
without MEMXRAY_TEST_PG_URL / MEMXRAY_TEST_REDIS_URL.

Each case plants data for deleted ids the way an incomplete delete leaves it,
checks that every piece is found, that ids which were not deleted are never
reported, and that a store with nothing left gives "none-found" (exit 0).
"""
import json

import psycopg
import pytest
from conftest import pg_db_url
from layouts import LANGGRAPH_DDL

from memxray import cli


def run(capsys, tmp_path, url, threads=(), users=(), *extra):
    args = ["verify-deleted", url, "--json", *extra]
    if threads:
        (tmp_path / "t.txt").write_text("# deleted threads\n" + "\n".join(threads) + "\n")
        args += ["--thread-ids", str(tmp_path / "t.txt")]
    if users:
        (tmp_path / "u.txt").write_text("\n".join(users) + "\n")
        args += ["--user-ids", str(tmp_path / "u.txt")]
    code = cli.main(args)
    return code, json.loads(capsys.readouterr().out)


def found(doc):
    return {(f["kind"], f["id"], f["location"], f["via"]): f["count"] for f in doc["found"]}


@pytest.fixture(scope="module")
def pg_db():
    """LangGraph checkpointer + store and Mem0 in one database.
    Kept: thread "keep", thread "slack:C1:T2" (its id starts with deleted
    "slack:C1"), user "alice". Deleted but left behind: thread "slack:C1"
    (blobs and writes only), user "bob" (store item, Mem0 memory, checkpoint
    metadata of thread "slack:C1")."""
    url = pg_db_url("verify")
    with psycopg.connect(url) as conn:
        conn.execute(LANGGRAPH_DDL)
        conn.execute("CREATE TABLE orders (id serial PRIMARY KEY, user_id text, notes text)")
        for tid, user in (("keep", "alice"), ("slack:C1:T2", "alice"), ("slack:C1", "bob")):
            conn.execute("INSERT INTO checkpoints VALUES (%s, '', 'c1', NULL, NULL, '{}', %s)",
                         (tid, json.dumps({"user_id": user, "step": 1})))
            conn.execute("INSERT INTO checkpoint_blobs VALUES (%s, '', 'messages', '1', 'msgpack', '\\x91')", (tid,))
            conn.execute("INSERT INTO checkpoint_writes VALUES (%s, '', 'c1', 't', 0, 'log', 'msgpack', '\\x91', '')",
                         (tid,))
        conn.execute("DELETE FROM checkpoints WHERE thread_id = 'slack:C1'")      # partial delete
        for prefix, key in (("memories.alice", "m1"), ("memories.bob", "m1"), ("memories.bob", "m2")):
            conn.execute("INSERT INTO store (prefix, key, value) VALUES (%s, %s, '{\"text\": \"x\"}')", (prefix, key))
        for i, user in enumerate(("alice", "bob")):
            conn.execute("INSERT INTO mem0 VALUES (gen_random_uuid(), '[0.1,0.2,0.3,0.4]', %s)",
                         (json.dumps({"data": "likes tea", "user_id": user}),))
        conn.execute("INSERT INTO orders (user_id, notes) VALUES ('bob', 'n'), ('alice', 'n')")
    return url


def test_pg_finds_every_leftover_of_deleted_ids(pg_db, capsys, tmp_path):
    code, doc = run(capsys, tmp_path, pg_db, ["slack:C1", "never-existed"], ["bob"])
    assert code == 1 and doc["verdict"] == "residue"
    # The checkpoint row of "slack:C1" (whose metadata named bob) was deleted, so
    # nothing is reported in checkpoints; its blob and write were not.
    assert found(doc) == {
        ("thread", "slack:C1", "checkpoint_blobs", "column thread_id"): 1,
        ("thread", "slack:C1", "checkpoint_writes", "column thread_id"): 1,
        ("user", "bob", "store", "prefix (namespace part)"): 2,
        ("user", "bob", "mem0", "payload.user_id"): 1,
        ("user", "bob", "orders", "column user_id"): 1,
    }
    # Thread "slack:C1:T2" starts with a deleted id but was not deleted.
    assert {f["id"] for f in doc["found"]} == {"slack:C1", "bob"}
    assert doc["ids_with_residue"] == {"thread": 1, "user": 1}
    assert doc["tool_version"] and doc["not_covered"]
    locations = {c["location"] for c in doc["checked"]}
    assert {"checkpoints", "checkpoint_blobs", "checkpoint_writes", "store", "mem0", "orders"} <= locations


def test_pg_none_found_for_ids_with_nothing_left(pg_db, capsys, tmp_path):
    code, doc = run(capsys, tmp_path, pg_db, ["gone-1"], ["carol"])
    assert code == 0 and doc["verdict"] == "none-found" and doc["found"] == []


def test_pg_timeout_makes_the_result_incomplete(pg_db, capsys, tmp_path, monkeypatch):
    """A check that cannot finish (here: a table locked by another session)
    turns "nothing found" into "incomplete", exit 3."""
    from memxray import verify
    monkeypatch.setattr(verify, "STATEMENT_TIMEOUT", "1s")
    with psycopg.connect(pg_db) as holder:
        holder.execute("LOCK TABLE checkpoint_blobs IN ACCESS EXCLUSIVE MODE")
        code, doc = run(capsys, tmp_path, pg_db, ["gone-1"])
        holder.rollback()
    assert code == 3 and doc["verdict"] == "incomplete"
    assert [x["location"] for x in doc["incomplete"]] == ["checkpoint_blobs"]
    # A residue found elsewhere still wins over an unfinished check.
    with psycopg.connect(pg_db) as holder:
        holder.execute("LOCK TABLE checkpoint_blobs IN ACCESS EXCLUSIVE MODE")
        code, doc = run(capsys, tmp_path, pg_db, ["slack:C1"])
        holder.rollback()
    assert code == 1 and doc["verdict"] == "residue" and doc["incomplete"]


def test_pg_uuid_columns_and_terminal_output(capsys, tmp_path):
    url = pg_db_url("verifyuuid")
    with psycopg.connect(url) as conn:
        conn.execute("CREATE TABLE thread (thread_id uuid PRIMARY KEY, metadata jsonb NOT NULL DEFAULT '{}', "
                     "\"values\" jsonb)")
        conn.execute("CREATE TABLE run (run_id uuid PRIMARY KEY, thread_id uuid NOT NULL, assistant_id uuid NOT NULL)")
        conn.execute("INSERT INTO run VALUES (gen_random_uuid(), '00000000-0000-0000-0000-000000000002', "
                     "gen_random_uuid())")
    (tmp_path / "t.txt").write_text("00000000-0000-0000-0000-000000000002\nnot-a-uuid\n")
    code = cli.main(["verify-deleted", url, "--thread-ids", str(tmp_path / "t.txt")])
    out = capsys.readouterr().out
    assert code == 1
    assert "RESIDUE" in out and "run" in out and "Not covered" in out


@pytest.fixture
def redis_with_leftovers(redis_url):
    import redis
    r = redis.Redis.from_url(redis_url)
    def doc(name, **fields):
        r.execute_command("JSON.SET", name, "$", json.dumps(fields))
    # Thread "slack:C1" deleted, but a write, a blob and its zset remain.
    # Thread "slack:C1:T2" is alive: every key of it must stay unreported.
    for tid, keep in (("slack:C1", False), ("slack:C1:T2", True)):
        if keep:
            doc(f"checkpoint:{tid}:__empty__:c1", thread_id=tid, checkpoint_ns="__empty__", checkpoint_id="c1")
            r.set(f"checkpoint_latest:{tid}:__empty__", f"checkpoint:{tid}:__empty__:c1")
        doc(f"checkpoint_write:{tid}:__empty__:c1:t:0", thread_id=tid, checkpoint_ns="", checkpoint_id="c1")
        doc(f"checkpoint_blob:{tid}:__empty__:messages:1", thread_id=tid, checkpoint_ns="__empty__")
        r.zadd(f"write_keys_zset:{tid}:__empty__:c1", {f"checkpoint_write:{tid}:__empty__:c1:t:0": 1})
    # User "bob" deleted: a Mem0 hash and a LangGraph store item remain.
    r.hset("mem0:mem0:1", mapping={"memory": "likes tea", "user_id": "bob"})
    r.hset("mem0:mem0:2", mapping={"memory": "likes coffee", "user_id": "alice"})
    doc("store:abc", prefix="memories.bob", key="m1", value={"text": "x"})
    doc("store:def", prefix="memories.alice", key="m1", value={"text": "y"})
    return redis_url


def test_redis_finds_leftovers_but_not_threads_sharing_a_prefix(redis_with_leftovers, capsys, tmp_path):
    code, doc = run(capsys, tmp_path, redis_with_leftovers, ["slack:C1"], ["bob"])
    assert code == 1 and doc["verdict"] == "residue"
    assert found(doc) == {
        ("thread", "slack:C1", "checkpoint_write:*", "key name + thread_id"): 1,
        ("thread", "slack:C1", "checkpoint_blob:*", "key name + thread_id"): 1,
        ("thread", "slack:C1", "write_keys_zset:*", "key name + thread_id"): 1,
        ("user", "bob", "mem0:*", "hash field"): 1,
        ("user", "bob", "store:*", "JSON namespace"): 1,
    }


def test_redis_none_found_and_key_budget(redis_with_leftovers, capsys, tmp_path):
    code, doc = run(capsys, tmp_path, redis_with_leftovers, ["gone-1"], ["carol"])
    assert code == 0 and doc["verdict"] == "none-found"
    code, doc = run(capsys, tmp_path, redis_with_leftovers, ["gone-1"], (), "--max-keys", "3")
    assert code == 3 and doc["verdict"] == "incomplete"
