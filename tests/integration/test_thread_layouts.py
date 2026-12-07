"""Deletion gaps in two more thread layouts, on a real Postgres. Skipped without
MEMXRAY_TEST_PG_URL. Creates and drops databases named mx_it_*.

The table definitions are copied from the projects' own migrations, not guessed:
- Fred (ThalesGroup/fred, weaver branch): libs/fred-runtime/fred_runtime/
  migrations/versions/b8c9d0e1f2a3_conversation_ownership.py (2026-12-07).
- LangGraph Server: final state after storage migrations 1-70 of the
  langchain/langgraph-api:3.12 image (2026-12-07), relevant tables and columns
  only. Migrations 45 and 46 dropped the foreign keys of run and the checkpoint
  tables to thread; thread_ttl keeps its ON DELETE CASCADE.
"""
import json

import psycopg
import pytest
from conftest import pg_db_url

from memxray import cli

FRED_TABLES = {
    "v2_langgraph_checkpoint": """
        thread_id varchar NOT NULL, checkpoint_ns varchar NOT NULL,
        checkpoint_id varchar NOT NULL, parent_checkpoint_id varchar,
        checkpoint_type varchar NOT NULL, checkpoint_blob bytea NOT NULL,
        metadata_json jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)""",
    "v2_langgraph_checkpoint_blob": """
        thread_id varchar NOT NULL, checkpoint_ns varchar NOT NULL,
        channel varchar NOT NULL, version varchar NOT NULL,
        value_type varchar NOT NULL, value_blob bytea NOT NULL,
        PRIMARY KEY (thread_id, checkpoint_ns, channel, version)""",
    "v2_langgraph_checkpoint_write": """
        thread_id varchar NOT NULL, checkpoint_ns varchar NOT NULL,
        checkpoint_id varchar NOT NULL, task_id varchar NOT NULL, idx integer NOT NULL,
        channel varchar NOT NULL, value_type varchar NOT NULL, value_blob bytea NOT NULL,
        task_path varchar NOT NULL,
        PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx)""",
    "v2_checkpoint_thread_owner": """
        thread_id varchar PRIMARY KEY, user_id varchar, space_id varchar,
        binding_json jsonb, created_at timestamptz NOT NULL DEFAULT now(),
        last_activity_at timestamptz NOT NULL DEFAULT now()""",
    "v2_checkpoint_hitl_claim": """
        thread_id varchar NOT NULL, checkpoint_ns varchar NOT NULL,
        interrupt_id varchar NOT NULL, claim_token varchar NOT NULL,
        status varchar NOT NULL, claimed_at timestamptz NOT NULL,
        PRIMARY KEY (thread_id, checkpoint_ns, interrupt_id)""",
}

SERVER_DDL = """
CREATE TABLE thread (
    thread_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), created_at timestamptz DEFAULT now(),
    updated_at timestamptz DEFAULT now(), metadata jsonb NOT NULL DEFAULT '{}',
    status text NOT NULL DEFAULT 'idle', config jsonb NOT NULL DEFAULT '{}', "values" jsonb,
    interrupts jsonb NOT NULL DEFAULT '{}', configured_ttl_strategy text, configured_ttl_minutes numeric);
CREATE TABLE run (
    run_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), thread_id uuid NOT NULL, assistant_id uuid NOT NULL,
    created_at timestamptz DEFAULT now(), metadata jsonb NOT NULL DEFAULT '{}',
    status text NOT NULL DEFAULT 'pending', kwargs jsonb NOT NULL);
CREATE TABLE checkpoints (
    thread_id uuid NOT NULL, checkpoint_id uuid NOT NULL, run_id uuid, parent_checkpoint_id uuid,
    checkpoint jsonb NOT NULL, metadata jsonb NOT NULL DEFAULT '{}', checkpoint_ns text NOT NULL DEFAULT '',
    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id));
CREATE TABLE checkpoint_blobs (
    thread_id uuid NOT NULL, channel text NOT NULL, version text NOT NULL, type text NOT NULL, blob bytea,
    checkpoint_ns text NOT NULL DEFAULT '', PRIMARY KEY (thread_id, checkpoint_ns, channel, version));
CREATE TABLE checkpoint_writes (
    thread_id uuid NOT NULL, checkpoint_id uuid NOT NULL, task_id uuid NOT NULL, idx integer NOT NULL,
    channel text NOT NULL, type text NOT NULL, blob bytea NOT NULL, checkpoint_ns text NOT NULL DEFAULT '',
    task_path text NOT NULL DEFAULT '', PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx));
CREATE TABLE thread_ttl (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    thread_id uuid NOT NULL REFERENCES thread(thread_id) ON DELETE CASCADE,
    strategy text NOT NULL DEFAULT 'delete', ttl_minutes numeric NOT NULL CHECK (ttl_minutes >= 0),
    created_at timestamp NOT NULL DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC'),
    expires_at timestamp GENERATED ALWAYS AS (created_at + (ttl_minutes * interval '1 minute')) STORED);
"""


def tid(n: int) -> str:
    return f"00000000-0000-0000-0000-00000000000{n}"


def scan(capsys, url):
    assert cli.main(["scan", url, "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    by: dict[str, list] = {}
    for f in doc["findings"]:
        by.setdefault(f["rule_id"], []).append(f)
    return doc, by


@pytest.fixture(scope="module")
def fred_db():
    """A: complete thread. B: checkpoints but no owner row. C: checkpoints
    deleted, the rest left. D: conversation deleted (Postgres cascades)."""
    url = pg_db_url("fred")
    a, b, c, d = (f"{x * 8}-0000-0000-0000-00000000000{i}" for i, x in enumerate("abcd", 1))
    with psycopg.connect(url) as conn:
        conn.execute("CREATE SCHEMA control_plane; "
                     "CREATE TABLE control_plane.session_metadata (session_id uuid PRIMARY KEY)")
        for table, definition in FRED_TABLES.items():
            conn.execute(f"CREATE TABLE {table} ({definition})")
            conn.execute(f"ALTER TABLE {table} ADD COLUMN conversation_id uuid GENERATED ALWAYS AS "
                         "(split_part(thread_id, ':', 1)::uuid) STORED NOT NULL")
            conn.execute(f"ALTER TABLE {table} ADD CONSTRAINT {table}_conversation_fk FOREIGN KEY "
                         "(conversation_id) REFERENCES control_plane.session_metadata(session_id) ON DELETE CASCADE")
        for t in (a, b, c, d):
            conn.execute("INSERT INTO control_plane.session_metadata VALUES (%s)", (t,))
            for i in range(2):
                conn.execute("INSERT INTO v2_langgraph_checkpoint (thread_id, checkpoint_ns, checkpoint_id, "
                             "checkpoint_type, checkpoint_blob, metadata_json) VALUES (%s, '', %s, 'msgpack', "
                             "'\\x80', '{}')", (t, f"c{i}"))
            conn.execute("INSERT INTO v2_langgraph_checkpoint_blob VALUES (%s, '', 'messages', '1', 'msgpack', "
                         "'\\x91a568656c6c6f')", (t,))
            conn.execute("INSERT INTO v2_langgraph_checkpoint_write VALUES (%s, '', 'c1', 'task', 0, 'log', "
                         "'msgpack', '\\x91a3616263', '')", (t,))
            conn.execute("INSERT INTO v2_checkpoint_hitl_claim VALUES (%s, '', 'int-1', 'tok', 'claimed', now())", (t,))
            if t != b:
                conn.execute("INSERT INTO v2_checkpoint_thread_owner (thread_id, user_id) VALUES (%s, 'u')", (t,))
        conn.execute("DELETE FROM v2_langgraph_checkpoint WHERE thread_id = %s", (c,))
        conn.execute("DELETE FROM control_plane.session_metadata WHERE session_id = %s", (d,))
    return url, (a, b, c, d)


def test_fred_left_behind_and_unowned_threads(fred_db, capsys):
    url, (a, b, c, d) = fred_db
    doc, by = scan(capsys, url)
    assert "fred" in doc["libraries"]
    [orphan] = by["MX-H007"]
    assert orphan["details"]["thread_id"] == c
    assert orphan["details"]["by_kind"] == {"v2_langgraph_checkpoint_blob": 1, "v2_langgraph_checkpoint_write": 1,
                                            "v2_checkpoint_hitl_claim": 1, "v2_checkpoint_thread_owner": 1}
    [unowned] = by["MX-H011"]
    assert unowned["location"] == "v2_langgraph_checkpoint"
    assert unowned["details"]["examples"] == [b] and unowned["details"]["threads"] == 1
    # Chat-history tables: snapshots repeat by design, so no duplicate findings.
    assert "MX-H003" not in by and "MX-H009" not in by
    # Every Fred table is deleted with its conversation, and memxray says so.
    fams = {f["name"]: f for f in doc["families"]}
    assert all(fams[t]["expires_with"] == "control_plane.session_metadata" for t in FRED_TABLES)


@pytest.fixture(scope="module")
def server_db():
    """1 live; 2 thread row deleted, data left; 3 'delete' TTL ran out 2 h ago;
    4 ran out 10 min ago (inside the grace period); 5 'keep_latest' ran out 2 h ago."""
    url = pg_db_url("lgserver")
    with psycopg.connect(url) as conn:
        conn.execute(SERVER_DDL)
        for n in range(1, 6):
            conn.execute("INSERT INTO thread (thread_id) VALUES (%s)", (tid(n),))
        for n in (1, 2, 3):
            for _ in range(3):
                conn.execute("INSERT INTO checkpoints (thread_id, checkpoint_id, checkpoint) "
                             "VALUES (%s, gen_random_uuid(), '{}')", (tid(n),))
        for n in (1, 2):
            for v in ("1", "2"):
                conn.execute("INSERT INTO checkpoint_blobs (thread_id, channel, version, type, blob) "
                             "VALUES (%s, 'messages', %s, 'msgpack', '\\x91a568656c6c6f')", (tid(n), v))
            conn.execute("INSERT INTO checkpoint_writes (thread_id, checkpoint_id, task_id, idx, channel, type, blob) "
                         "VALUES (%s, gen_random_uuid(), gen_random_uuid(), 0, 'log', 'msgpack', '\\x91')", (tid(n),))
            conn.execute("INSERT INTO run (thread_id, assistant_id, kwargs) VALUES (%s, gen_random_uuid(), '{}')",
                         (tid(n),))
        for n, strategy, ago in ((3, "delete", "3 hours"), (4, "delete", "70 minutes"), (5, "keep_latest", "3 hours")):
            conn.execute("INSERT INTO thread_ttl (thread_id, strategy, ttl_minutes, created_at) VALUES "
                         "(%s, %s, 60, (now() AT TIME ZONE 'UTC') - %s::interval)", (tid(n), strategy, ago))
        conn.execute("DELETE FROM thread WHERE thread_id = %s", (tid(2),))
    return url


def test_langgraph_server_left_behind_and_expired_threads(server_db, capsys):
    doc, by = scan(capsys, server_db)
    assert "langgraph-server" in doc["libraries"]
    [orphan] = by["MX-H007"]
    assert orphan["details"]["thread_id"] == tid(2)
    # Each leftover row counted once, though checkpoint_blobs is checked against both thread and checkpoints.
    assert orphan["details"]["by_kind"] == {"checkpoints": 3, "checkpoint_blobs": 2, "checkpoint_writes": 1, "run": 1}
    [expired] = by["MX-H008"]
    assert expired["location"] == "thread" and expired["details"]["expired"] == 1
    assert "TTL sweep" in expired["message"]


def test_app_table_named_thread_is_not_treated_as_langgraph_server(capsys):
    url = pg_db_url("appthread")
    with psycopg.connect(url) as conn:
        conn.execute("CREATE TABLE thread (thread_id text PRIMARY KEY, title text)")
        conn.execute("CREATE TABLE run (run_id text PRIMARY KEY, thread_id text)")
        conn.execute("INSERT INTO run VALUES ('r1', 'no-such-thread')")
    doc, by = scan(capsys, url)
    assert "langgraph-server" not in doc["libraries"] and "MX-H007" not in by
