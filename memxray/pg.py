"""Read-only scan of AI agent memory stored in Postgres.

Each table is one "family". Layouts checked against real libraries
(2026-12-05): LangGraph langgraph-checkpoint-postgres 3.2.1 (checkpoints,
checkpoint_blobs, checkpoint_writes, store) and Mem0 2.2.1 pgvector (one
table named after the collection: id, vector, payload). Other tables are
read generically: every text, JSON and bytea column is checked.

Agent memory often lives in the application's own database, next to ordinary
tables (users, orders). Tables that do not look like agent memory (see
memory_kind) are listed for their size and checked by the Trust rules, but get
no Health findings (expiry, staleness, duplicates, ...): an orders table that
never expires is not a problem.

The connection is put in read-only mode, so Postgres itself refuses writes.
Every query is bounded (LIMIT) and runs under a statement timeout; a check that
times out is skipped with a note instead of failing the scan.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import time
from collections import defaultdict
from datetime import datetime, timezone

from . import detect
from .scan import (OWNER_FIELDS, READ_CAP, TEXT_FIELDS, _TRANSCRIPT, Family, Memory, Report,
                   _HASH_OR_UUID, _age_from_json, _looks_binary, _normal, _redact,
                   _strings, add_memory, duplicate_families, expired_field, is_past,
                   near_duplicates, note_invisible, note_near, note_not_fact, note_secrets,
                   string_leaves)

# LangGraph chat history: every snapshot repeats earlier messages by design.
HISTORY_TABLES = {"checkpoints", "checkpoint_blobs", "checkpoint_writes"}
EXPIRY_COLUMNS = ("expires_at", "expire_at", "expiry", "expires", "expiration")
TIME_COLUMNS = ("created_at", "updated_at", "inserted_at", "timestamp", "ts")
OWNER_COLUMNS = ("prefix", "thread_id", *OWNER_FIELDS)   # who a row belongs to
TEXT_TYPES = {"text", "character varying", "character", "json", "jsonb", "bytea"}
# Vector index copies of another table's rows (LangGraph store_vectors): not compared for near-duplicates.
INDEX_TABLES = {"store_vectors"}

STATEMENT_TIMEOUT = "60s"     # per statement, for memxray's own session
ORPHAN_ROW_CAP = 1_000_000     # rows of each LangGraph child table the orphan check looks at

# Tables of known agent-memory libraries, recognised by name and columns.
KNOWN_LAYOUTS = (
    ("langgraph", {"checkpoints", "checkpoint_blobs", "checkpoint_writes"}, {"thread_id", "checkpoint_ns"}),
    ("langgraph", {"store"}, {"prefix", "key", "value"}),
    ("langgraph", {"store_vectors"}, {"prefix", "key", "embedding"}),
    # LangGraph Server (self-hosted langgraph-api): threads, runs and thread TTLs.
    ("langgraph-server", {"thread"}, {"thread_id", "metadata", "values"}),
    ("langgraph-server", {"run"}, {"run_id", "thread_id", "assistant_id"}),
    ("langgraph-server", {"thread_ttl"}, {"thread_id", "strategy", "expires_at"}),
)
MEM0_COLUMNS = {"id", "vector", "payload"}
# Other tables count as agent memory when the name says so or they hold embeddings.
MEMORY_NAME = re.compile(r"memor(y|ies)|mem0|checkpoint|langgraph|langchain|agent|llm|embedding|vector"
                         r"|chat|conversation|transcript", re.IGNORECASE)
MEMORY_COLUMN_NAMES = {"memory", "memories", "embedding", "embeddings"}


def fred_role(table: str) -> tuple[str, str] | None:
    """(prefix, suffix) for a Fred checkpoint-side table name, else None."""
    for suffix in (FRED_CHECKPOINT, *(s for s, _ in FRED_CHILDREN)):
        if table.endswith(suffix):
            prefix = table[:-len(suffix)]
            if not prefix or prefix.endswith("_"):
                return prefix, suffix
    return None


def is_history(table: str) -> bool:
    """Chat-history tables: every snapshot repeats earlier messages by design."""
    role = fred_role(table)
    return table in HISTORY_TABLES or bool(role and role[1] != FRED_OWNER)


def thread_links(scanned: set, server_threads: set = frozenset()) -> list[tuple]:
    """(schema, parent, child, join columns) for every pair of thread tables
    that must stay consistent: a child row with no parent row is left behind.
    server_threads: (schema, "thread") tables recognised as LangGraph Server's.
    Pairs whose tables were not both scanned are left out."""
    links = []
    for schema in sorted({s_ for s_, _ in scanned}):
        names = {t for s_, t in scanned if s_ == schema}
        if "checkpoints" in names:
            for child in ("checkpoint_blobs", "checkpoint_writes"):
                links.append((schema, "checkpoints", child, ("thread_id", "checkpoint_ns")))
        if (schema, "thread") in server_threads:     # LangGraph Server: thread is the root
            for child in SERVER_CHILDREN:
                links.append((schema, "thread", child, ("thread_id",)))
        for t in sorted(names):
            role = fred_role(t)
            if role and role[1] == FRED_CHECKPOINT:
                for suffix, per_ns in FRED_CHILDREN:
                    links.append((schema, t, role[0] + suffix,
                                  ("thread_id", "checkpoint_ns") if per_ns else ("thread_id",)))
    return [ln for ln in links if (ln[0], ln[2]) in scanned]


def memory_kind(table: str, cols: dict) -> tuple[str | None, str | None]:
    """(library, None) for a known LangGraph or Mem0 table, (None, reason) for
    another table that looks like agent memory, (None, None) otherwise.
    cols: column name -> type name (udt_name, e.g. 'vector', 'jsonb')."""
    names = set(cols)
    for lib, tables, need in KNOWN_LAYOUTS:
        if table in tables and need <= names:
            return lib, None
    if fred_role(table) and "thread_id" in names:
        return "fred", None
    if MEM0_COLUMNS <= names:
        return "mem0", None
    if MEMORY_NAME.search(table):
        return None, "name"
    if "vector" in cols.values() or names & MEMORY_COLUMN_NAMES:
        return None, "column"
    return None, None


# Thread data left behind: child rows whose thread (or thread + namespace) has
# no parent row any more. Read-only; one query per child table, looking at no
# more than {cap} child rows (the parent lookup uses its primary key or index).
ORPHAN_SQL = """
    SELECT x.thread_id::text, count(*), coalesce(sum(x.sz), 0)
    FROM (SELECT {cols}, pg_column_size(t.*) AS sz FROM {child} t LIMIT {cap}) x
    WHERE NOT EXISTS (SELECT 1 FROM {parent} c WHERE {match})
    GROUP BY x.thread_id"""
COUNT_UP_TO_SQL = "SELECT count(*) FROM (SELECT 1 FROM {child} LIMIT {cap}) s"

# Fred (ThalesGroup/fred, weaver branch, migration b8c9d0e1f2a3): LangGraph
# checkpoint tables under a configurable prefix ("v2_" in that migration),
# plus a per-thread owner row that per-user erase and the idle sweep select from.
FRED_CHECKPOINT = "langgraph_checkpoint"
FRED_CHILDREN = (("langgraph_checkpoint_blob", True), ("langgraph_checkpoint_write", True),
                 ("checkpoint_hitl_claim", True), ("checkpoint_thread_owner", False))  # (suffix, per namespace)
FRED_OWNER = "checkpoint_thread_owner"
# Threads with checkpoints but no owner row (bounded like the orphan check).
UNOWNED_SQL = """
    SELECT x.thread_id::text FROM (SELECT DISTINCT thread_id FROM {parent} LIMIT {cap}) x
    WHERE NOT EXISTS (SELECT 1 FROM {owner} o WHERE o.thread_id = x.thread_id)"""

# LangGraph Server (langchain/langgraph-api image, storage migrations 35-60):
# run and checkpoint tables lost their foreign key to thread (migrations 45, 46),
# so the server's own code must delete them; thread_ttl keeps its cascade.
SERVER_CHILDREN = ("checkpoints", "checkpoint_blobs", "checkpoint_writes", "run")
TTL_GRACE = "1 hour"     # the TTL sweep runs periodically; only report threads well past it
EXPIRED_THREADS_SQL = """
    SELECT count(*), min(expires_at) FROM (SELECT expires_at FROM {ttl}
        WHERE strategy = 'delete' AND expires_at < (now() AT TIME ZONE 'UTC') - interval {grace}
        LIMIT {cap}) s"""

# Foreign keys whose rows are deleted with the parent row (ON DELETE CASCADE).
CASCADE_SQL = """
    SELECT cn.nspname, c.relname, pn.nspname, p.relname
    FROM pg_constraint k
    JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace cn ON cn.oid = c.relnamespace
    JOIN pg_class p ON p.oid = k.confrelid JOIN pg_namespace pn ON pn.oid = p.relnamespace
    WHERE k.contype = 'f' AND k.confdeltype = 'c' AND k.conrelid <> k.confrelid"""

# Readable UTF-8 runs inside packed bytes (LangGraph stores messages as msgpack).
_UTF8_RUN = re.compile(
    rb"(?:[\t\n\r\x20-\x7e]|[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}"
    rb"|[\xf0-\xf4][\x80-\xbf]{3}){12,}")


def _msgpack_strings(b: bytes, out: list, depth: int = 0) -> int:
    """Collect every string in a msgpack buffer (ext payloads are read as
    msgpack too, which is how LangGraph nests messages). Returns bytes used.
    Raises ValueError on anything that is not valid msgpack."""
    i, n = 0, len(b)

    def need(k):
        if i + k > n:
            raise ValueError("truncated")

    stack = 1   # items still to read at this level
    while stack and i < n:
        stack -= 1
        t = b[i]; i += 1
        if t <= 0x7f or t >= 0xe0 or t in (0xc0, 0xc2, 0xc3):
            continue                                    # int, nil, bool
        if 0xa0 <= t <= 0xbf or t in (0xd9, 0xda, 0xdb):  # str
            if t <= 0xbf:
                ln = t & 0x1f
            else:
                w = {0xd9: 1, 0xda: 2, 0xdb: 4}[t]; need(w)
                ln = int.from_bytes(b[i:i + w], "big"); i += w
            need(ln)
            out.append(b[i:i + ln].decode("utf-8", errors="replace")); i += ln
        elif 0x90 <= t <= 0x9f:
            stack += t & 0x0f                            # fixarray
        elif 0x80 <= t <= 0x8f:
            stack += 2 * (t & 0x0f)                      # fixmap
        elif t in (0xdc, 0xdd):
            w = 2 if t == 0xdc else 4; need(w)
            stack += int.from_bytes(b[i:i + w], "big"); i += w
        elif t in (0xde, 0xdf):
            w = 2 if t == 0xde else 4; need(w)
            stack += 2 * int.from_bytes(b[i:i + w], "big"); i += w
        elif t in (0xc4, 0xc5, 0xc6):                    # bin
            w = {0xc4: 1, 0xc5: 2, 0xc6: 4}[t]; need(w)
            ln = int.from_bytes(b[i:i + w], "big"); i += w + ln
        elif t in (0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3):
            i += {0xca: 4, 0xcb: 8, 0xcc: 1, 0xcd: 2, 0xce: 4, 0xcf: 8,
                  0xd0: 1, 0xd1: 2, 0xd2: 4, 0xd3: 8}[t]
        elif t in (0xd4, 0xd5, 0xd6, 0xd7, 0xd8):        # fixext: 1 type byte + data
            i += 1 + {0xd4: 1, 0xd5: 2, 0xd6: 4, 0xd7: 8, 0xd8: 16}[t]
        elif t in (0xc7, 0xc8, 0xc9):                    # ext: len, type, payload
            w = {0xc7: 1, 0xc8: 2, 0xc9: 4}[t]; need(w + 1)
            ln = int.from_bytes(b[i:i + w], "big"); i += w + 1
            need(ln)
            if depth < 8:
                try:
                    _msgpack_strings(b[i:i + ln], out, depth + 1)
                except ValueError:
                    pass
            i += ln
        else:
            raise ValueError(f"bad byte {t:#x}")
    return i


def _blob_texts(b: bytes):
    """Text inside a bytea value: decode msgpack properly when it is msgpack,
    otherwise fall back to readable UTF-8 runs."""
    out: list[str] = []
    try:
        if _msgpack_strings(b, out) == len(b):   # must use every byte, or it is not msgpack
            yield from (s for s in out if len(s) >= 12)
            return
        out = []
    except (ValueError, KeyError):
        if len(b) >= READ_CAP and out:     # cut off at the read cap: keep what parsed
            yield from (s for s in out if len(s) >= 12)
            return
    for m in _UTF8_RUN.finditer(b):
        yield m.group().decode("utf-8", errors="replace")


def _leaf(path: str) -> str:
    """Last field name in a JSON path like .value.text or .messages[3].content."""
    return re.sub(r"\[\d+\]$", "", path).rsplit(".", 1)[-1]


def _age(v) -> float | None:
    if isinstance(v, datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        return max(0.0, time.time() - v.timestamp())
    return None


def read_order(tables: list) -> list:
    """Agent-memory tables first, then the others; within each group the
    smallest first (by the planner's estimate; unknown last), so that what a
    small table leaves of its share goes to the bigger ones."""
    return sorted(tables, key=lambda t: (not t["memory_like"], t["estimate"] < 0, t["estimate"], t["key"]))


def fair_share(budget: int, tables_left: int) -> int:
    """Rows the next table may read: an equal part of what is left for its group."""
    return -(-budget // tables_left) if budget > 0 and tables_left > 0 else 0


def scan_pg(url: str, match: str = "*", max_keys: int = 100_000,
            stale_days: int = 30, read_content: bool = True, judge=None) -> Report:
    try:
        import psycopg
        from psycopg import sql
    except ImportError:
        raise SystemExit("Postgres support needs psycopg: pip install 'memxray[postgres]'")

    t0 = time.time()
    notes: list[str] = []
    families: list[Family] = []
    flagged: dict[str, Memory] = {}
    not_facts: dict[str, Memory] = {}
    invisible: dict[str, Memory] = {}
    dupes: dict[str, dict[str, int]] = defaultdict(dict)
    near: dict[str, dict] = {}
    orphan_threads: dict[str, dict] = {}
    unowned: list[dict] = []
    libraries: set[str] = set()
    count = 0
    partial: list[str] = []       # tables read only in part
    unread: list[str] = []        # tables not read at all (budget used up)
    timed_out: list[str] = []
    selected = match != "*"       # tables picked with --match count as agent memory

    with psycopg.connect(url, connect_timeout=5) as conn:
        conn.read_only = True   # Postgres refuses any write in this session
        cur = conn.cursor()
        cur.execute(sql.SQL("SET statement_timeout = {}").format(sql.Literal(STATEMENT_TIMEOUT)))
        cur.execute("SELECT pg_database_size(current_database())")
        db_size = cur.fetchone()[0]
        # Only tables this role may read; reltuples is the planner's row estimate.
        cur.execute("""
            SELECT n.nspname, c.relname, pg_total_relation_size(c.oid), c.reltuples::bigint
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind IN ('r', 'p')
              AND n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname NOT LIKE 'pg_toast%'
              AND has_table_privilege(c.oid, 'SELECT')
            ORDER BY 3 DESC""")
        tables = [(s_, t_, size, est) for s_, t_, size, est in cur.fetchall()
                  if not t_.endswith("_migrations")
                  and (fnmatch.fnmatch(t_, match) or fnmatch.fnmatch(f"{s_}.{t_}", match))]
        cur.execute("""
            SELECT table_schema, table_name, column_name, data_type, udt_name
            FROM information_schema.columns
            WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
            ORDER BY table_schema, table_name, ordinal_position""")
        columns: dict[tuple, list] = defaultdict(list)
        for s_, t_, c, dt, udt in cur.fetchall():
            columns[(s_, t_)].append((c, dt, udt))

        info = []
        server_threads = set()
        for schema, table, size, est in tables:
            cols = columns.get((schema, table), [])
            lib, why = memory_kind(table, {c: udt for c, _, udt in cols})
            if lib:
                libraries.add(lib)
            if lib == "langgraph-server" and table == "thread":
                server_threads.add((schema, table))
            info.append({"key": (schema, table), "size": size, "estimate": est, "cols": cols,
                         "memory_like": bool(lib or why or selected)})
        info = read_order(info)
        budget = max_keys
        left = {True: sum(t["memory_like"] for t in info), False: sum(not t["memory_like"] for t in info)}

        for t in info:
            schema, table = t["key"]
            cols = [(c, dt) for c, dt, _ in t["cols"]]
            names = [c for c, _ in cols]
            fam = Family(_fam_name(schema, table))
            fam.bytes = t["size"]
            fam.types["table"] = 1
            fam.memory_like = t["memory_like"]
            families.append(fam)
            memory_like = fam.memory_like
            # Agent memory shares the whole budget; other tables share what it leaves.
            limit = fair_share(budget, left[memory_like])
            left[memory_like] -= 1
            if limit <= 0:
                fam.truncated = t["estimate"] != 0
                if fam.truncated:
                    unread.append(fam.name)
                continue

            cur.execute("""SELECT a.attname FROM pg_index i
                           JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
                           WHERE i.indrelid = %s::regclass AND i.indisprimary""",
                        (f'"{schema}"."{table}"',))
            pk = [r[0] for r in cur.fetchall()] or names[:1]

            expiry = next((c for c in EXPIRY_COLUMNS if c in names), None)
            tcol = next((c for c in TIME_COLUMNS if c in names), None)
            content = [(c, ty) for c, ty in cols if ty in TEXT_TYPES] if read_content else []

            exprs, fields = [], []
            for c in pk:
                exprs.append(sql.SQL("{}::text").format(sql.Identifier(c))); fields.append(("pk", c))
            if expiry:
                exprs.append(sql.Identifier(expiry)); fields.append(("expiry", expiry))
            if tcol:
                exprs.append(sql.Identifier(tcol)); fields.append(("time", tcol))
            for c, ty in content:
                if ty == "bytea":
                    exprs.append(sql.SQL("substring({} from 1 for {})").format(
                        sql.Identifier(c), sql.Literal(READ_CAP)))
                else:
                    exprs.append(sql.SQL("left({}::text, {})").format(
                        sql.Identifier(c), sql.Literal(READ_CAP)))
                fields.append((ty, c))

            # One row more than the plan allows: if it comes, the table was not read in full.
            q = sql.SQL("SELECT {} FROM {}.{} LIMIT {}").format(
                sql.SQL(", ").join(exprs), sql.Identifier(schema), sql.Identifier(table),
                sql.Literal(limit + 1))

            try:
                with conn.transaction():      # savepoint: a timeout here does not end the scan
                    with conn.cursor(name=f"md_{hashlib.md5(f'{schema}.{table}'.encode()).hexdigest()[:8]}") as rc:
                        rc.itersize = 2000
                        rc.execute(q)
                        for row in rc:
                            if fam.keys >= limit:
                                fam.truncated = True
                                break
                            count += 1
                            fam.keys += 1
                            _read_row(fam, row, fields, pk, expiry, tcol, table, memory_like, stale_days,
                                      judge, flagged, not_facts, invisible, dupes, near)
            except psycopg.errors.QueryCanceled:
                fam.truncated = True
                timed_out.append(f"{fam.name} (after {fam.keys:,} rows)")
            budget -= fam.keys
            if fam.truncated and fam.keys:
                est = t["estimate"]
                partial.append(f"{fam.name} ({fam.keys:,} of {'about ' + format(est, ',') if est > fam.keys else 'more'} rows)")

        # Thread data left behind, per thread: LangGraph PostgresSaver, Fred, LangGraph Server.
        scanned = {t["key"] for t in info}
        fams_by_key = {t["key"]: f for t, f in zip(info, families)}
        left_behind: dict[tuple, tuple] = {}    # (thread, child) -> (rows, bytes)
        for schema, parent, child, keys in thread_links(scanned, server_threads):
            try:
                with conn.transaction():
                    cur.execute(sql.SQL(ORPHAN_SQL).format(
                        cols=sql.SQL(", ").join(sql.SQL("t.{}").format(sql.Identifier(k)) for k in keys),
                        match=sql.SQL(" AND ").join(sql.SQL("c.{0} = x.{0}").format(sql.Identifier(k))
                                                    for k in keys),
                        child=sql.Identifier(schema, child), parent=sql.Identifier(schema, parent),
                        cap=sql.Literal(ORPHAN_ROW_CAP)))
                    rows = cur.fetchall()
                    cur.execute(sql.SQL(COUNT_UP_TO_SQL).format(
                        child=sql.Identifier(schema, child), cap=sql.Literal(ORPHAN_ROW_CAP + 1)))
                    if cur.fetchone()[0] > ORPHAN_ROW_CAP:
                        notes.append(f"orphaned thread check looked at the first "
                                     f"{ORPHAN_ROW_CAP:,} rows of {_fam_name(schema, child)} only.")
            except psycopg.errors.QueryCanceled:
                notes.append(f"orphaned thread check skipped for {_fam_name(schema, child)} "
                             f"(against {_fam_name(schema, parent)}): it hit the {STATEMENT_TIMEOUT} "
                             "statement timeout.")
                continue
            for tid, n, nbytes in rows:
                # A child can be checked against two parents (LangGraph Server: checkpoints
                # and thread); count its rows once, keeping the larger finding.
                k = (tid, _fam_name(schema, child))
                if n > left_behind.get(k, (0, 0))[0]:
                    left_behind[k] = (n, int(nbytes))
        for (tid, child), (n, nbytes) in left_behind.items():
            o = orphan_threads.setdefault(tid, {"thread_id": tid, "keys": 0, "bytes": 0, "by_prefix": {}})
            o["keys"] += n
            o["bytes"] += nbytes
            o["by_prefix"][child] = n

        # Fred: threads whose checkpoints have no owner row.
        for schema, table in sorted(scanned):
            role = fred_role(table)
            owner = (schema, role[0] + FRED_OWNER) if role else None
            if not role or role[1] != FRED_CHECKPOINT or owner not in scanned:
                continue
            try:
                with conn.transaction():
                    cur.execute(sql.SQL(UNOWNED_SQL).format(
                        parent=sql.Identifier(schema, table), owner=sql.Identifier(*owner),
                        cap=sql.Literal(ORPHAN_ROW_CAP)))
                    tids = [r[0] for r in cur.fetchall()]
            except psycopg.errors.QueryCanceled:
                notes.append(f"unowned thread check skipped for {_fam_name(schema, table)}: "
                             f"it hit the {STATEMENT_TIMEOUT} statement timeout.")
                continue
            if tids:
                unowned.append({"family": _fam_name(schema, table), "owner_table": _fam_name(*owner),
                                "threads": len(tids), "examples": sorted(tids)[:5]})

        # LangGraph Server: threads past a 'delete' TTL that are still stored.
        for schema, table in sorted(server_threads):
            ttl = (schema, "thread_ttl")
            if ttl not in scanned:
                continue
            try:
                with conn.transaction():
                    cur.execute(sql.SQL(EXPIRED_THREADS_SQL).format(
                        ttl=sql.Identifier(*ttl), grace=sql.Literal(TTL_GRACE),
                        cap=sql.Literal(ORPHAN_ROW_CAP)))
                    n, oldest = cur.fetchone()
            except psycopg.errors.QueryCanceled:
                notes.append(f"expired thread check skipped for {_fam_name(*ttl)}: "
                             f"it hit the {STATEMENT_TIMEOUT} statement timeout.")
                continue
            # Reported on the thread table; thread_ttl's own expires_at also covers
            # 'keep_latest' TTLs and the sweep's grace period, so it is not counted.
            fams_by_key[ttl].expired = 0
            fam = fams_by_key[(schema, table)]
            if n:
                fam.expired = n
                fam.expiry_source = f"column {_fam_name(*ttl)}.expires_at"
                fam.expired_since = oldest.strftime("%Y-%m-%d %H:%M UTC") if oldest else ""

        # Tables whose rows are deleted with another scanned table's rows.
        cur.execute(CASCADE_SQL)
        names = {f.name for f in families}
        for cs, ct, ps, pt in cur.fetchall():
            child, parent = _fam_name(cs, ct), _fam_name(ps, pt)
            if child in names and parent in names:
                for f in families:
                    if f.name == child and f.expires_with is None:
                        f.expires_with = parent
        conn.rollback()

    truncated = bool(partial or unread or timed_out)
    groups = [g for g in dupes.values() if len(g) > 1]
    near_fams, near_examples, near_capped = near_duplicates(near, lambda rowkey: rowkey.split(" [", 1)[0])
    if near_capped:
        notes.append(f"near-duplicate check compared only the first {detect.NEAR_MAX_PER_OWNER:,} "
                     f"memories (by row) of {near_capped:,} owners.")
    other = [f.name for f in families if not f.memory_like]
    if other:
        notes.append(f"{len(other):,} table{'s do' if len(other) != 1 else ' does'} not look like agent memory "
                     f"({', '.join(other[:4])}{', ...' if len(other) > 4 else ''}): listed for size and checked "
                     "by the Trust rules only, no expiry, staleness or duplicate findings. Pass --match to "
                     "treat a table as agent memory.")
    if any(f.expires_with for f in families):
        notes.append("tables marked 'via <table>' in the no-expiry column lose their rows when the "
                     "parent row is deleted (ON DELETE CASCADE), so they are not reported on their own.")
    if "langgraph" in libraries:
        notes.append("LangGraph Postgres layout found: checkpoint tables keep full chat history "
                     "in every snapshot by design, so they are left out of the duplicate count. "
                     "Their messages are packed binary; memxray reads the text inside.")
    if judge is not None:
        notes.append(judge.note())
    if timed_out:
        notes.append(f"reading stopped at the {STATEMENT_TIMEOUT} statement timeout for: {', '.join(timed_out[:5])}.")
    if partial or unread:
        notes.append(f"row budget {max_keys:,} (--max-keys) shared between tables, agent memory first: "
                     + (f"read in part: {', '.join(partial[:5])}{' and more' if len(partial) > 5 else ''}. " if partial else "")
                     + (f"not read: {', '.join(unread[:5])}{' and more' if len(unread) > 5 else ''}. " if unread else "")
                     + "Raise --max-keys to read more.")

    return Report(
        url_redacted=_redact(url), scanned_keys=count, truncated=truncated,
        seconds=time.time() - t0, used_memory=db_size, maxmemory=None, eviction_policy=None,
        stale_days=stale_days,
        families=sorted(families, key=lambda f: f.bytes, reverse=True),
        flagged=sorted(flagged.values(), key=lambda m: (-m.verdict.score, m.key)),
        duplicate_groups=len(groups), duplicate_entries=sum(len(g) - 1 for g in groups),
        duplicate_bytes=sum(sum(sorted(g.values())[1:]) for g in groups),
        notes=notes, libraries=sorted(libraries), backend="postgres",
        not_facts=sorted(not_facts.values(), key=lambda m: (-m.verdict.score, -m.copies, m.key)),
        duplicate_families=duplicate_families(groups, lambda rowkey: rowkey.split(" [", 1)[0]),
        near_duplicate_families=near_fams, near_duplicate_examples=near_examples,
        orphaned_threads=sorted(orphan_threads.values(), key=lambda t: (-t["bytes"], t["thread_id"])),
        unowned_threads=unowned,
        invisible=sorted(invisible.values(), key=lambda m: m.key),
    )


def _read_row(fam, row, fields, pk, expiry, tcol, table, memory_like, stale_days, judge,
              flagged, not_facts, invisible, dupes, near) -> None:
    """Checks on one table row. Health bookkeeping (duplicates, near-duplicates,
    not-a-fact, invisible characters) only for tables that look like agent memory."""
    vals = dict(zip((f"{k}:{c}" for k, c in fields), row))
    rowid = ", ".join(f"{c}={vals[f'pk:{c}']}" for c in pk)
    rowkey = f"{fam.name} [{rowid}]"
    if not expiry or vals[f"expiry:{expiry}"] is None:
        fam.no_ttl += 1
    row_expired = None
    if expiry and is_past(vals[f"expiry:{expiry}"]):
        row_expired = f"column {expiry}"

    texts, age, owner_bits, leaves, covered, shown = [], None, [], [], [], set()
    if tcol:
        age = _age(vals[f"time:{tcol}"])
    for kind, c in fields:
        v = vals[f"{kind}:{c}"]
        if v is None or kind in ("pk", "expiry", "time"):
            continue
        if c in OWNER_COLUMNS:
            owner_bits.append(f"{c}={v}")
            continue
        if kind == "bytea":
            texts += [(f".{c}", t) for t in _blob_texts(bytes(v))]
        elif kind in ("json", "jsonb"):
            try:
                obj = json.loads(v)
            except ValueError:
                continue
            # Secrets in any field, whatever its name or length (checkpoint
            # metadata holds config values like api_key).
            leaves += string_leaves(obj, f".{c}", c)
            if row_expired is None and (ef := expired_field(obj)):
                row_expired = f"field {ef}"
            if isinstance(obj, dict):
                for f in OWNER_FIELDS:
                    if isinstance(obj.get(f), (str, int)):
                        owner_bits.append(f"{f}={obj[f]}")
                if age is None:
                    age = _age_from_json(v)
            texts += [(f".{c}{p[1:]}", t) for p, t in _strings(obj)]
        else:
            texts.append((f".{c}", v))
            leaves.append((f".{c}", c, v))
    if row_expired:
        fam.expired += 1
        fam.expiry_source = row_expired
    if age is not None and age > stale_days * 86400:
        fam.stale += 1
    if texts:
        fam.with_text += 1

    owner = fam.name + "|" + "|".join(owner_bits)
    for ref, text in texts:
        text = text.strip()
        if not text or _looks_binary(text) or _HASH_OR_UUID.match(text):
            continue
        if memory_like and (len(text) >= 12 and not is_history(table)
                            and _leaf(ref) in TEXT_FIELDS):
            h = hashlib.sha1((owner + "|" + _normal(text)).encode()).hexdigest()
            dupes[h][rowkey] = len(text.encode())
            if table not in INDEX_TABLES and not _TRANSCRIPT.search(fam.name):
                note_near(near, owner, rowkey, text)
        if memory_like and not is_history(table):
            note_not_fact(not_facts, rowkey, ref, text, fam.name)
        v = detect.check(text)
        if judge is not None:
            v = judge.review(text, v)
        if v.flagged:
            add_memory(flagged, _normal(text), rowkey, ref, text, v)
            shown.add(text)
            if "secret" in v.categories:
                covered.append(text)
        elif memory_like:
            note_invisible(invisible, rowkey, ref, text, fam.name)
    # Secrets in any field, whatever its name or length (LangGraph copies
    # config values like api_key into checkpoint metadata).
    note_secrets(flagged, rowkey, leaves, covered)
    if memory_like:
        for ref, _, text in leaves:
            if not any(text in t for t in shown):
                note_invisible(invisible, rowkey, ref, text, fam.name)


def _fam_name(schema: str, table: str) -> str:
    return f"{schema}.{table}" if schema != "public" else table
