"""memxray against a real Postgres 17 + pgvector, on an application database
that also holds LangGraph and Mem0 memory. Skipped without MEMXRAY_TEST_PG_URL.
Creates and drops databases named mx_it_*."""
import json

import psycopg
import pytest
from conftest import pg_db_url, with_db
from layouts import ARGON2, BCRYPT, DB_URL_SECRET, JWT, OPENAI_KEY, PBKDF2, seed_pg

from memxray import cli, pg
from memxray.findings import build


@pytest.fixture(scope="module")
def app_db():
    url = pg_db_url("app")
    with psycopg.connect(url) as conn:
        expect = seed_pg(conn)
    return url, expect


def scan_json(capsys, url, *args):
    code = cli.main(["scan", url, "--json", *args])
    return code, json.loads(capsys.readouterr().out)


def table_counts(url):
    with psycopg.connect(url) as c:
        tables = c.execute("SELECT schemaname, relname FROM pg_stat_user_tables").fetchall()
        return {f"{s}.{t}": c.execute(f'SELECT count(*), md5(string_agg(x::text, \'\' ORDER BY x::text)) '
                                      f'FROM "{s}"."{t}" x').fetchone() for s, t in tables}


def test_app_tables_are_listed_but_get_no_health_findings(app_db, capsys):
    url, expect = app_db
    code, doc = scan_json(capsys, url)
    assert code == 0
    fams = {f["name"]: f for f in doc["families"]}
    assert expect["memory_tables"] | expect["app_tables"] <= set(fams)
    for t in expect["memory_tables"]:
        assert fams[t]["memory_like"], t
    for t in expect["app_tables"]:
        assert not fams[t]["memory_like"], t
    health_locations = {f["location"] for f in doc["findings"] if f["kind"] == "health"}
    assert not health_locations & expect["app_tables"]
    assert any("do not look like agent memory" in n for n in doc["notes"])
    # Memory tables still get theirs.
    rules = {(f["rule_id"], f["location"]) for f in doc["findings"]}
    assert ("MX-H001", "checkpoints") in rules
    assert ("MX-H008", "store") in rules and ("MX-H008", "mem0") in rules
    assert ("MX-H009", "store") in rules
    assert [f["details"]["thread_id"] for f in doc["findings"] if f["rule_id"] == "MX-H007"] == [expect["orphan_thread"]]
    h10 = [f for f in doc["findings"] if f["rule_id"] == "MX-H010"]
    assert len(h10) == 1 and h10[0]["location"].startswith("store [") and "\\u200d" in h10[0]["snippet"]


def test_password_hashes_are_not_secrets(app_db, capsys):
    url, _ = app_db
    _, doc = scan_json(capsys, url)
    secret_rows = [f["location"] for f in doc["findings"] if f["rule_id"] == "MX-T009"]
    assert not [r for r in secret_rows if r.startswith("users")], secret_rows
    # The real secrets are found, and masked.
    text = json.dumps(doc)
    assert any(r.startswith("checkpoints [") for r in secret_rows)     # api_key in metadata
    assert sum(r.startswith("mem0 [") for r in secret_rows) == 2         # JWT and DB URL
    for s in (OPENAI_KEY, JWT, DB_URL_SECRET, BCRYPT, ARGON2, PBKDF2):
        assert s not in text


def test_row_budget_reads_memory_first_and_marks_truncation(app_db, capsys):
    url, _ = app_db
    code, doc = scan_json(capsys, url, "--max-keys", "300")
    fams = {f["name"]: f for f in doc["families"]}
    with psycopg.connect(url) as c:
        for t in ("checkpoints", "checkpoint_blobs", "checkpoint_writes", "store", "store_vectors", "mem0"):
            n = c.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
            assert fams[t]["keys"] == n and not fams[t]["truncated"], t     # read in full
    assert fams["events"]["truncated"] and 0 < fams["events"]["keys"] < 300
    assert fams["users"]["keys"] == 12 and not fams["users"]["truncated"]
    assert doc["scanned_keys"] <= 300 and doc["truncated"]
    assert any("read in part" in n and "events" in n for n in doc["notes"])


def test_budget_used_up_before_app_tables(app_db, capsys):
    url, _ = app_db
    _, doc = scan_json(capsys, url, "--max-keys", "20")
    fams = {f["name"]: f for f in doc["families"]}
    assert fams["events"]["keys"] == 0 and fams["events"]["truncated"]
    assert sum(fams[t]["keys"] for t in ("checkpoints", "store", "mem0", "checkpoint_blobs",
                                         "checkpoint_writes", "store_vectors")) == 20
    assert any("not read:" in n for n in doc["notes"])


def test_orphan_check_timeout_is_skipped_with_a_note(app_db, capsys, monkeypatch):
    url, expect = app_db
    monkeypatch.setattr(pg, "STATEMENT_TIMEOUT", "500ms")
    monkeypatch.setattr(pg, "ORPHAN_SQL", "SELECT x.thread_id, count(*), 0 FROM "
                        "(SELECT thread_id FROM {child} LIMIT {cap}) x, pg_sleep(2) GROUP BY 1 -- {parent}")
    code, doc = scan_json(capsys, url)
    assert code == 0
    assert sum("hit the 500ms statement timeout" in n for n in doc["notes"]) == 2
    assert not [f for f in doc["findings"] if f["rule_id"] == "MX-H007"]
    # The session is still usable after the timeout: later checks ran.
    fams = {f["name"]: f for f in doc["families"]}
    assert fams["store_vectors"]["expires_with"] == "store"


def test_scan_writes_nothing(app_db):
    url, _ = app_db
    before = table_counts(url)
    build(pg.scan_pg(url))
    assert table_counts(url) == before


def test_documented_readonly_role(app_db, capsys):
    """The Postgres role from docs/readonly-setup.md can scan and cannot write."""
    url, _ = app_db
    with psycopg.connect(url, autocommit=True) as c:
        c.execute("DROP ROLE IF EXISTS mx_it_ro")
        c.execute("CREATE ROLE mx_it_ro LOGIN PASSWORD 'pw-it-ro'")
        c.execute("ALTER ROLE mx_it_ro SET default_transaction_read_only = on")
        db = c.execute("SELECT current_database()").fetchone()[0]
        c.execute(f'GRANT CONNECT ON DATABASE "{db}" TO mx_it_ro')
        c.execute("GRANT pg_read_all_data TO mx_it_ro")
    import re
    ro = re.sub(r"://[^@/]*@", "://mx_it_ro:pw-it-ro@", url, count=1)
    code, doc = scan_json(capsys, ro)
    assert code == 0 and doc["scanned_keys"] > 0
    with psycopg.connect(ro) as c, pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        c.execute("CREATE TABLE probe (x int)")


def test_with_db_helper():
    assert with_db("postgresql://u:p@h:5432/postgres?sslmode=disable", "x") == "postgresql://u:p@h:5432/x?sslmode=disable"
    assert with_db("postgresql://u:p@h", "x") == "postgresql://u:p@h/x"
