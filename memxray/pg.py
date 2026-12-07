"""Read-only scan of AI agent memory stored in Postgres.

Each table is one "family". Layouts checked against real libraries
(2026-12-05): LangGraph langgraph-checkpoint-postgres 3.2.1 (checkpoints,
checkpoint_blobs, checkpoint_writes, store) and Mem0 2.2.1 pgvector (one
table named after the collection: id, vector, payload). Other tables are
read generically: every text, JSON and bytea column is checked.

The connection is put in read-only mode, so Postgres itself refuses writes.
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
                   near_duplicates, note_near, note_not_fact, note_secrets, string_leaves)

# LangGraph chat history: every snapshot repeats earlier messages by design.
HISTORY_TABLES = {"checkpoints", "checkpoint_blobs", "checkpoint_writes"}
EXPIRY_COLUMNS = ("expires_at", "expire_at", "expiry", "expires", "expiration")
TIME_COLUMNS = ("created_at", "updated_at", "inserted_at", "timestamp", "ts")
OWNER_COLUMNS = ("prefix", "thread_id", *OWNER_FIELDS)   # who a row belongs to
TEXT_TYPES = {"text", "character varying", "character", "json", "jsonb", "bytea"}
# Vector index copies of another table's rows (LangGraph store_vectors): not compared for near-duplicates.
INDEX_TABLES = {"store_vectors"}

# LangGraph Postgres: blobs and writes whose (thread_id, checkpoint_ns) has no
# checkpoints row any more. Read-only; one query per child table.
ORPHAN_SQL = """
    SELECT x.thread_id, count(*), coalesce(sum(pg_column_size(x.*)), 0)
    FROM {child} x
    WHERE NOT EXISTS (SELECT 1 FROM {parent} c
                      WHERE c.thread_id = x.thread_id AND c.checkpoint_ns = x.checkpoint_ns)
    GROUP BY x.thread_id"""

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
    dupes: dict[str, dict[str, int]] = defaultdict(dict)
    near: dict[str, dict] = {}
    orphan_threads: dict[str, dict] = {}
    libraries: set[str] = set()
    count, truncated = 0, False

    with psycopg.connect(url, connect_timeout=5) as conn:
        conn.read_only = True   # Postgres refuses any write in this session
        cur = conn.cursor()
        cur.execute("SET statement_timeout = '60s'")
        cur.execute("SELECT pg_database_size(current_database())")
        db_size = cur.fetchone()[0]
        cur.execute("""
            SELECT n.nspname, c.relname, pg_total_relation_size(c.oid)
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind IN ('r', 'p')
              AND n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname NOT LIKE 'pg_toast%'
            ORDER BY 3 DESC""")
        tables = [(s, t, size) for s, t, size in cur.fetchall()
                  if not t.endswith("_migrations")
                  and (fnmatch.fnmatch(t, match) or fnmatch.fnmatch(f"{s}.{t}", match))]

        for schema, table, size in tables:
            if count >= max_keys:
                truncated = True
                break
            cur.execute("""SELECT column_name, data_type FROM information_schema.columns
                           WHERE table_schema = %s AND table_name = %s
                           ORDER BY ordinal_position""", (schema, table))
            cols = cur.fetchall()
            names = [c for c, _ in cols]
            cur.execute("""SELECT a.attname FROM pg_index i
                           JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
                           WHERE i.indrelid = %s::regclass AND i.indisprimary""",
                        (f'"{schema}"."{table}"',))
            pk = [r[0] for r in cur.fetchall()] or names[:1]

            if table in HISTORY_TABLES or table == "store":
                libraries.add("langgraph")
            if {"id", "vector", "payload"} <= set(names):
                libraries.add("mem0")

            expiry = next((c for c in EXPIRY_COLUMNS if c in names), None)
            tcol = next((c for c in TIME_COLUMNS if c in names), None)
            content = [(c, t) for c, t in cols if t in TEXT_TYPES] if read_content else []

            exprs, fields = [], []
            for c in pk:
                exprs.append(sql.SQL("{}::text").format(sql.Identifier(c))); fields.append(("pk", c))
            if expiry:
                exprs.append(sql.Identifier(expiry)); fields.append(("expiry", expiry))
            if tcol:
                exprs.append(sql.Identifier(tcol)); fields.append(("time", tcol))
            for c, t in content:
                if t == "bytea":
                    exprs.append(sql.SQL("substring({} from 1 for {})").format(
                        sql.Identifier(c), sql.Literal(READ_CAP)))
                else:
                    exprs.append(sql.SQL("left({}::text, {})").format(
                        sql.Identifier(c), sql.Literal(READ_CAP)))
                fields.append((t, c))

            fam = Family(_fam_name(schema, table))
            fam.bytes = size
            fam.types["table"] = 1
            limit = max_keys - count
            q = sql.SQL("SELECT {} FROM {}.{} LIMIT {}").format(
                sql.SQL(", ").join(exprs), sql.Identifier(schema), sql.Identifier(table),
                sql.Literal(limit))

            with conn.cursor(name=f"md_{hashlib.md5(table.encode()).hexdigest()[:8]}") as rc:
                rc.itersize = 2000
                rc.execute(q)
                for row in rc:
                    count += 1
                    fam.keys += 1
                    vals = dict(zip((f"{k}:{c}" for k, c in fields), row))
                    rowid = ", ".join(f"{c}={vals[f'pk:{c}']}" for c in pk)
                    rowkey = f"{fam.name} [{rowid}]"
                    if not expiry or vals[f"expiry:{expiry}"] is None:
                        fam.no_ttl += 1
                    row_expired = None
                    if expiry and is_past(vals[f"expiry:{expiry}"]):
                        row_expired = f"column {expiry}"

                    texts, age, owner_bits, leaves, covered = [], None, [], [], []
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
                        if (len(text) >= 12 and table not in HISTORY_TABLES
                                and _leaf(ref) in TEXT_FIELDS):
                            h = hashlib.sha1((owner + "|" + _normal(text)).encode()).hexdigest()
                            dupes[h][rowkey] = len(text.encode())
                            if table not in INDEX_TABLES and not _TRANSCRIPT.search(fam.name):
                                note_near(near, owner, rowkey, text)
                        if table not in HISTORY_TABLES:
                            note_not_fact(not_facts, rowkey, ref, text, fam.name)
                        v = detect.check(text)
                        if judge is not None:
                            v = judge.review(text, v)
                        if v.flagged:
                            add_memory(flagged, _normal(text), rowkey, ref, text, v)
                            if "secret" in v.categories:
                                covered.append(text)
                    # Secrets in any field, whatever its name or length (LangGraph copies
                    # config values like api_key into checkpoint metadata).
                    note_secrets(flagged, rowkey, leaves, covered)
            families.append(fam)

        # Thread data left behind (LangGraph PostgresSaver), per thread.
        scanned = {(s_, t_) for s_, t_, _ in tables}
        for schema in sorted({s_ for s_, _ in scanned}):
            if (schema, "checkpoints") not in scanned:
                continue
            for child, kind in (("checkpoint_blobs", "checkpoint_blobs"), ("checkpoint_writes", "checkpoint_writes")):
                if (schema, child) not in scanned:
                    continue
                cur.execute(sql.SQL(ORPHAN_SQL).format(
                    child=sql.Identifier(schema, child), parent=sql.Identifier(schema, "checkpoints")))
                for tid, n, nbytes in cur.fetchall():
                    t = orphan_threads.setdefault(tid, {"thread_id": tid, "keys": 0, "bytes": 0, "by_prefix": {}})
                    t["keys"] += n
                    t["bytes"] += int(nbytes)
                    t["by_prefix"][kind] = t["by_prefix"].get(kind, 0) + n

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

    groups = [g for g in dupes.values() if len(g) > 1]
    near_fams, near_examples, near_capped = near_duplicates(near, lambda rowkey: rowkey.split(" [", 1)[0])
    if near_capped:
        notes.append(f"near-duplicate check compared only the first {detect.NEAR_MAX_PER_OWNER:,} "
                     f"memories (by row) of {near_capped:,} owners.")
    if any(f.expires_with for f in families):
        notes.append("tables marked 'via <table>' in the no-expiry column lose their rows when the "
                     "parent row is deleted (ON DELETE CASCADE), so they are not reported on their own.")
    if "langgraph" in libraries:
        notes.append("LangGraph Postgres layout found: checkpoint tables keep full chat history "
                     "in every snapshot by design, so they are left out of the duplicate count. "
                     "Their messages are packed binary; memxray reads the text inside.")
    if judge is not None:
        notes.append(judge.note())
    if truncated:
        notes.append(f"stopped after {max_keys:,} rows (raise --max-keys to scan more).")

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
    )


def _fam_name(schema: str, table: str) -> str:
    return f"{schema}.{table}" if schema != "public" else table
