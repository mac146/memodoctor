"""memxray verify-deleted: is anything of these deleted threads or users still stored?

You give it the ids you deleted (a deletion journal: thread ids, user ids, or
both) and point it at any copy of the store: the live database, a replica, or
a database restored from a backup. It reports every place where data for one
of those ids is still stored, with row or key counts, and states exactly what
it searched, so that "nothing found" can be read for what it covers.

Read-only, like the scan: Postgres connections are set read-only and every
query runs under a statement timeout; on Redis only read commands are sent,
with CLIENT NO-TOUCH where available.

Three outcomes (exit code):
  residue (1)     data for at least one id was found
  none-found (0)  nothing found, and every planned check finished
  incomplete (3)  nothing found, but a check timed out or the key budget ran
                  out, so the result proves nothing about the part not searched
"""
from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone

from . import __version__
from .scan import _redact

# Keys of a JSON value or column that name the user a row belongs to.
JSON_USER_KEYS = ("user_id", "userId", "owner")
TEXT_UDTS = {"text", "varchar", "bpchar", "name", "citext"}
INT_UDTS = {"int2", "int4", "int8", "numeric"}
STATEMENT_TIMEOUT = "60s"
# Never part of any check, whatever the store: say so in every result.
NOT_COVERED = ("Only the database at the given URL was searched, as it is now. Not covered: other "
               "replicas or backups (point memxray at each copy you need to check), files outside "
               "the database, and storage-level leftovers such as Postgres dead tuples before VACUUM, "
               "write-ahead log, or freed pages.")


class JournalError(ValueError):
    pass


def load_ids(path: str) -> list[str]:
    """One id per line; blank lines and lines starting with '#' are skipped."""
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError as e:
        raise JournalError(f"cannot read id file {path}: {e.strerror or e}") from e
    ids = list(dict.fromkeys(ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")))
    if not ids:
        raise JournalError(f"id file {path} has no ids")
    return ids


def _result(url: str, backend: str, thread_ids: list, user_ids: list) -> dict:
    return {
        "tool": "memxray", "tool_version": __version__, "command": "verify-deleted",
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "url": _redact(url), "backend": backend,
        "ids": {"thread": len(thread_ids), "user": len(user_ids)},
        "found": [], "checked": [], "not_checked": [], "incomplete": [],
        "not_covered": NOT_COVERED,
    }


def _finish(res: dict, t0: float) -> dict:
    res["found"].sort(key=lambda f: (f["kind"], f["id"], f["location"], f["via"]))
    res["seconds"] = round(time.time() - t0, 2)
    res["ids_with_residue"] = {
        k: len({f["id"] for f in res["found"] if f["kind"] == k}) for k in ("thread", "user")}
    res["verdict"] = "residue" if res["found"] else ("incomplete" if res["incomplete"] else "none-found")
    return res


def exit_code(res: dict) -> int:
    return {"residue": 1, "none-found": 0, "incomplete": 3}[res["verdict"]]


# --- Postgres ---------------------------------------------------------------

def _typed_ids(udt: str, ids: list[str]):
    """(SQL array type, ids that can be of that column type) for an id column."""
    if udt == "uuid":
        ok = []
        for i in ids:
            try:
                ok.append(str(uuid.UUID(i)))
            except ValueError:
                pass
        return "uuid[]", ok
    if udt in INT_UDTS:
        return "bigint[]", [i for i in ids if re.fullmatch(r"-?\d{1,18}", i)]
    if udt in TEXT_UDTS:
        return "text[]", ids
    return None, ids     # other types: compare as text


def verify_pg(url: str, thread_ids: list[str], user_ids: list[str]) -> dict:
    try:
        import psycopg
        from psycopg import sql
    except ImportError:
        raise SystemExit("Postgres support needs psycopg: pip install 'memxray[postgres]'")
    from .pg import memory_kind

    t0 = time.time()
    res = _result(url, "postgres", thread_ids, user_ids)
    with psycopg.connect(url, connect_timeout=5) as conn:
        conn.read_only = True
        cur = conn.cursor()
        cur.execute(sql.SQL("SET statement_timeout = {}").format(sql.Literal(STATEMENT_TIMEOUT)))
        cur.execute("""
            SELECT n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname NOT LIKE 'pg_toast%' AND has_table_privilege(c.oid, 'SELECT')
            ORDER BY 1, 2""")
        tables = cur.fetchall()
        cur.execute("""
            SELECT table_schema, table_name, column_name, udt_name FROM information_schema.columns
            WHERE table_schema NOT IN ('pg_catalog', 'information_schema')""")
        columns: dict[tuple, dict] = {}
        for s_, t_, c, udt in cur.fetchall():
            columns.setdefault((s_, t_), {})[c] = udt

        for schema, table in tables:
            cols = columns.get((schema, table), {})
            name = table if schema == "public" else f"{schema}.{table}"
            lib, why = memory_kind(table, cols)
            memory_like = bool(lib or why)
            checks = []     # (kind, ids, via, id expression, where clause, extra FROM)
            ident = sql.Identifier(schema, table)
            for kind, ids, col in (("thread", thread_ids, "thread_id"), ("user", user_ids, "user_id")):
                if ids and col in cols:
                    arr, typed = _typed_ids(cols[col], ids)
                    if not typed:
                        continue
                    c = sql.Identifier(col)
                    if arr:
                        where = sql.SQL("{} = ANY({}::" + arr + ")").format(c, sql.Literal(typed))
                    else:
                        where = sql.SQL("{}::text = ANY({}::text[])").format(c, sql.Literal(typed))
                    checks.append((kind, f"column {col}", sql.SQL("{}::text").format(c), where, None))
            if user_ids and memory_like:
                for col, udt in cols.items():
                    if udt not in ("json", "jsonb"):
                        continue
                    for k in JSON_USER_KEYS:
                        e = sql.SQL("{} ->> {}").format(sql.Identifier(col), sql.Literal(k))
                        checks.append(("user", f"{col}.{k}", e,
                                       sql.SQL("{} = ANY({}::text[])").format(e, sql.Literal(user_ids)), None))
                if "prefix" in cols and cols["prefix"] in TEXT_UDTS and lib == "langgraph":
                    # LangGraph store namespaces: ("memories", "<user id>") is stored as "memories.<user id>".
                    checks.append(("user", "prefix (namespace part)", sql.SQL("seg"),
                                   sql.SQL("seg = ANY({}::text[])").format(sql.Literal(user_ids)),
                                   sql.SQL(", unnest(string_to_array(prefix, '.')) AS seg")))
            if not checks:
                if memory_like:
                    looked = ([] if not thread_ids else ["a thread_id column"]) + \
                             ([] if not user_ids else ["a user_id column", "a JSON column"])
                    res["not_checked"].append({"location": name, "why": "has no " + " or ".join(looked)})
                continue
            for kind, via, expr, where, extra in checks:
                q = sql.SQL("SELECT {expr}, count(*) FROM {t}{extra} WHERE {where} GROUP BY 1").format(
                    expr=expr, t=ident, extra=extra or sql.SQL(""), where=where)
                try:
                    with conn.transaction():
                        cur.execute(q)
                        rows = cur.fetchall()
                except psycopg.errors.QueryCanceled:
                    res["incomplete"].append({"location": name, "via": via,
                                              "why": f"hit the {STATEMENT_TIMEOUT} statement timeout"})
                    continue
                except psycopg.errors.Error as e:     # e.g. invalid JSON text in a json column
                    res["incomplete"].append({"location": name, "via": via,
                                              "why": f"{type(e).__name__}: {str(e).splitlines()[0][:120]}"})
                    continue
                res["checked"].append({"location": name, "kind": kind, "via": via,
                                       "memory_like": memory_like})
                for found_id, n in rows:
                    res["found"].append({"kind": kind, "id": found_id, "location": name, "via": via,
                                         "count": n, "unit": "rows"})
        conn.rollback()
    return _finish(res, t0)


# --- Redis --------------------------------------------------------------------

# langgraph-checkpoint-redis key families keyed by thread: "<family>:<thread id>:..."
THREAD_FAMILIES = ("checkpoint", "checkpoint_write", "checkpoint_blob", "write_keys_zset",
                   "checkpoint_latest", "write_registry")
BATCH = 500


def _thread_prefix_ids(rest: str, ids: set) -> list[str]:
    """Ids in `ids` that `rest` starts with, each followed by ':'."""
    out, i = [], rest.find(":")
    while i != -1:
        if rest[:i] in ids:
            out.append(rest[:i])
        i = rest.find(":", i + 1)
    return out


def _json_values(raw) -> dict:
    """JSON.GET key $.a $.b ... answers {"$.a": [v], ...}; one path answers [v]."""
    if raw is None:
        return {}
    try:
        v = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return v if isinstance(v, dict) else {}


def verify_redis(url: str, thread_ids: list[str], user_ids: list[str],
                 max_keys: int = 1_000_000) -> dict:
    import redis
    from .scan import _no_touch_hook

    t0 = time.time()
    res = _result(url, "redis", thread_ids, user_ids)
    touch: dict = {}
    r = redis.Redis.from_url(url, decode_responses=False, socket_timeout=10, socket_connect_timeout=5,
                             redis_connect_func=_no_touch_hook(touch))
    tids, uids = set(thread_ids), set(user_ids)

    # One pass over the keyspace (bounded): thread candidates by key name; every
    # hash and JSON document as a user candidate.
    keys: list[bytes] = []
    scanned = 0
    for k in r.scan_iter(count=1000):
        scanned += 1
        if scanned > max_keys:
            res["incomplete"].append({"location": "*", "via": "SCAN",
                                      "why": f"stopped after {max_keys:,} keys (--max-keys)"})
            break
        keys.append(k)
    res["keys_scanned"] = min(scanned, max_keys)

    thread_cand: list[tuple] = []        # (key, family, rest, candidate ids)
    for k in keys:
        s = k.decode("utf-8", "replace")
        fam, _, rest = s.partition(":")
        if tids and fam in THREAD_FAMILIES:
            cands = _thread_prefix_ids(rest, tids)
            if cands:
                thread_cand.append((k, fam, rest, cands))

    types: dict[bytes, str] = {}
    need_type = [k for k, *_ in thread_cand] if not uids else keys
    for i in range(0, len(need_type), BATCH):
        p = r.pipeline(transaction=False)
        for k in need_type[i:i + BATCH]:
            p.type(k)
        for k, t in zip(need_type[i:i + BATCH], p.execute()):
            types[k] = t.decode() if isinstance(t, bytes) else t

    # Threads: a JSON document says its own thread_id; other keys (sorted sets,
    # strings) are given to the longest matching thread id, counting thread ids
    # seen in documents too, so thread "a" does not claim keys of thread "a:b".
    if thread_cand:
        doc_tid: dict[bytes, str] = {}
        json_keys = [k for k, *_ in thread_cand if types.get(k) == "ReJSON-RL"]
        for i in range(0, len(json_keys), BATCH):
            p = r.pipeline(transaction=False)
            for k in json_keys[i:i + BATCH]:
                p.execute_command("JSON.GET", k, "$.thread_id")
            for k, raw in zip(json_keys[i:i + BATCH], p.execute()):
                try:
                    v = json.loads(raw) if raw else []
                except ValueError:
                    v = []
                if v and isinstance(v[0], str):
                    doc_tid[k] = v[0]
        seen = set(doc_tid.values())
        counts: dict[tuple, int] = {}
        for k, fam, rest, cands in thread_cand:
            if k in doc_tid:
                owner = doc_tid[k] if doc_tid[k] in tids else None
            else:
                owner = max(cands + _thread_prefix_ids(rest, seen), key=len)
                owner = owner if owner in tids else None
            if owner:
                counts[(owner, fam)] = counts.get((owner, fam), 0) + 1
        for (tid, fam), n in counts.items():
            res["found"].append({"kind": "thread", "id": tid, "location": f"{fam}:*",
                                 "via": "key name + thread_id", "count": n, "unit": "keys"})
        for fam in THREAD_FAMILIES:
            res["checked"].append({"location": f"{fam}:*", "kind": "thread", "via": "key name + thread_id"})
    elif tids:
        for fam in THREAD_FAMILIES:
            res["checked"].append({"location": f"{fam}:*", "kind": "thread", "via": "key name + thread_id"})

    # Users: hashes with a user_id field (Mem0), JSON documents with a user key
    # or a LangGraph store namespace containing the id.
    if uids:
        counts = {}
        hashes = [k for k in keys if types.get(k) == "hash"]
        docs = [k for k in keys if types.get(k) == "ReJSON-RL"]
        for i in range(0, len(hashes), BATCH):
            p = r.pipeline(transaction=False)
            for k in hashes[i:i + BATCH]:
                p.hmget(k, *JSON_USER_KEYS)
            for k, vals in zip(hashes[i:i + BATCH], p.execute()):
                for v in vals:
                    v = v.decode("utf-8", "replace") if isinstance(v, bytes) else v
                    if v in uids:
                        fam = k.decode("utf-8", "replace").split(":", 1)[0]
                        counts[(v, f"{fam}:*", "hash field")] = counts.get((v, f"{fam}:*", "hash field"), 0) + 1
                        break
        paths = [f"$.{u}" for u in JSON_USER_KEYS] + [f"$.metadata.{u}" for u in JSON_USER_KEYS] + ["$.prefix"]
        for i in range(0, len(docs), BATCH):
            p = r.pipeline(transaction=False)
            for k in docs[i:i + BATCH]:
                p.execute_command("JSON.GET", k, *paths)
            for k, raw in zip(docs[i:i + BATCH], p.execute()):
                vals = _json_values(raw)
                hit = None
                for path, v in vals.items():
                    if not v or not isinstance(v[0], str):
                        continue
                    if path == "$.prefix":
                        hit = next((seg for seg in v[0].split(".") if seg in uids), None)
                    elif v[0] in uids:
                        hit = v[0]
                    if hit:
                        via = "JSON namespace" if path == "$.prefix" else f"JSON {path[2:]}"
                        fam = k.decode("utf-8", "replace").split(":", 1)[0]
                        counts[(hit, f"{fam}:*", via)] = counts.get((hit, f"{fam}:*", via), 0) + 1
                        break
        for (uid, loc, via), n in counts.items():
            res["found"].append({"kind": "user", "id": uid, "location": loc, "via": via,
                                 "count": n, "unit": "keys"})
        res["not_checked"].append({"location": "string, list, set, sorted set and stream values",
                                   "why": "not searched for user ids"})
        res["checked"].append({"location": "every hash", "kind": "user", "via": "fields " + ", ".join(JSON_USER_KEYS)})
        res["checked"].append({"location": "every JSON document", "kind": "user",
                               "via": "user keys at top level and in metadata, store namespace"})
    r.close()
    return _finish(res, t0)
