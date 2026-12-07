"""Read-only scan of a Redis instance holding AI agent memory.

Only read commands are sent: INFO, CONFIG GET, SCAN, TYPE, MEMORY USAGE, PTTL,
OBJECT IDLETIME, GETRANGE, HSCAN, LRANGE, SRANDMEMBER, ZRANGE, XRANGE, JSON.GET,
plus CLIENT NO-TOUCH ON for memxray's own connection (it writes no data).

Key access times: reading a value (GETRANGE, HSCAN, LRANGE, ZRANGE, SRANDMEMBER,
XRANGE, JSON.GET) normally updates the key's LRU/LFU access data, which Redis uses
for OBJECT IDLETIME and for choosing what to evict. TYPE, PTTL, MEMORY USAGE,
OBJECT and SCAN do not (Redis looks those keys up with LOOKUP_NOTOUCH; checked on
Redis 8.12, see bench/real/redis_touch_probe.py). So memxray turns on CLIENT
NO-TOUCH (Redis 7.2+) on every connection it opens, and reads OBJECT IDLETIME
before any value of the batch either way.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timezone

import redis

from . import detect

READ_CAP = 64 * 1024          # bytes of a value we read for content checks
COLLECTION_CAP = 50           # items read from lists, sets, hashes, streams
TEXT_FIELDS = ("text", "content", "memory", "message", "value", "fact", "data",
               "summary", "body", "output", "input", "observation", "note")
OWNER_FIELDS = ("user_id", "userId", "agent_id", "agentId", "run_id", "session_id",
                "sessionId", "namespace")
TIME_FIELDS = ("created_at", "createdAt", "timestamp", "ts", "updated_at",
               "updatedAt", "last_accessed", "time", "date")

_ID_SEGMENT = re.compile(
    r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"   # uuid
    r"|[0-9a-f]{12,}|[0-9A-HJKMNP-TV-Z]{26}|\d+|[A-Za-z0-9_\-]{20,})$",  # hex, ulid, number, long token
    re.IGNORECASE)


_NOT_DIGIT = re.compile(r"\D")
_BAD_CHARS = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f�]")


@functools.lru_cache(maxsize=65536)
def _is_id(seg: str) -> bool:
    if seg.isalpha():
        return False
    if _ID_SEGMENT.match(seg):
        return True
    # Short prefixed ids like u58530762, user_123, msg-0042: mostly digits.
    digits = len(_NOT_DIGIT.sub("", seg))
    return digits >= 4 and digits >= len(seg) // 2


# Known layouts of agent-memory libraries: first key segment -> library.
# Their middle segments are free-form ids (thread ids, namespaces), so the
# generic id rules cannot collapse them; group by prefix instead.
# LangGraph Redis (langgraph-checkpoint-redis 0.6.0), verified 2026-12-05.
KNOWN_PREFIXES = {
    "checkpoint": "langgraph", "checkpoint_write": "langgraph",
    "checkpoint_latest": "langgraph", "checkpoint_blob": "langgraph",
    "write_keys_zset": "langgraph", "store": "langgraph", "store_vectors": "langgraph",
    "write_registry": "langgraph",   # shallow saver: write_registry:<thread>:<ns>:shallow
}
# Keys that hold full chat history again in every snapshot, by design:
# repeated text there is not waste, so skip it in the duplicate count.
HISTORY_PREFIXES = {"checkpoint", "checkpoint_write", "checkpoint_blob", "write_registry"}
# Copies of other memories (LangGraph's vector index of the store): not
# memories of their own, so they are left out of the near-duplicate check.
INDEX_PREFIXES = {"store_vectors"}
# Expiry dates kept inside a value (Mem0 keeps expiration_date in its payload).
EXPIRY_FIELDS = ("expiration_date", "expires_at", "expire_at", "expiry", "expires", "expiration")


def _prefix(key: str) -> str:
    return re.split(r"[:/|]", key, maxsplit=1)[0]


def family_of(key: str) -> str:
    """Collapse ids so keys of the same kind group together.

    user:u42001:memory:9f1c...  ->  user:*:memory:*
    """
    pre = _prefix(key)
    if pre in KNOWN_PREFIXES and pre != key:
        return pre + ":*"
    parts = re.split(r"([:/|])", key)
    fam = "".join("*" if p not in (":", "/", "|") and _is_id(p) else p for p in parts)
    # Keep families short so a deep key does not create its own family.
    segs = re.split(r"[:/|]", fam)
    if len(segs) > 7:
        fam = ":".join(segs[:7]) + ":…"
    return fam


@dataclass
class Memory:
    key: str
    text: str
    ref: str             # where inside the key the text came from
    verdict: detect.Verdict
    copies: int = 1      # same text flagged in this many keys (shown once)
    content_hash: str = ""   # sha256 of the normalised text, for fingerprints (not in --json)


@dataclass
class Family:
    name: str
    keys: int = 0
    bytes: int = 0
    no_ttl: int = 0
    stale: int = 0
    with_text: int = 0
    types: dict = field(default_factory=dict)  # plain dict: asdict() fails on defaultdict before Python 3.12
    biggest: list = field(default_factory=list)   # (bytes, key)
    expired: int = 0           # past an expiry date kept in the data, but still stored
    expiry_source: str = ""    # where that date was: "column expires_at", "field expiration_date"
    expired_since: str = ""    # oldest such expiry, when known (LangGraph Server thread TTL)
    expires_with: str | None = None   # Postgres: rows go with this table (ON DELETE CASCADE)
    memory_like: bool = True   # Postgres: looks like agent memory (else: listed for size only)
    truncated: bool = False    # Postgres: the table has more rows than were read


@dataclass
class Report:
    url_redacted: str
    scanned_keys: int
    truncated: bool
    seconds: float
    used_memory: int | None
    maxmemory: int | None
    eviction_policy: str | None
    stale_days: int
    families: list[Family]
    flagged: list[Memory]
    duplicate_groups: int
    duplicate_entries: int
    duplicate_bytes: int
    notes: list[str]
    libraries: list[str] = field(default_factory=list)
    backend: str = "redis"
    not_facts: list[Memory] = field(default_factory=list)   # hygiene: not a user fact
    duplicate_families: dict = field(default_factory=dict)  # family/table -> extra copies
    near_duplicate_families: dict = field(default_factory=dict)  # family/table -> near-duplicate memories
    near_duplicate_examples: dict = field(default_factory=dict)  # family/table -> up to 3 example pairs
    orphaned_threads: list = field(default_factory=list)    # LangGraph thread data with no live thread
    unowned_threads: list = field(default_factory=list)     # MX-H011: Fred threads with no owner row
    invisible: list[Memory] = field(default_factory=list)   # MX-H010: invisible characters in a value
    # Redis: True when no key's access time (LRU/LFU) was changed by the scan;
    # False when values were read without CLIENT NO-TOUCH. None for Postgres.
    access_times_unchanged: bool | None = None


def _redact(url: str) -> str:
    return re.sub(r"//([^:@/]*):([^@/]*)@", r"//\1:***@", url)


def _strings(obj, path="$"):
    """Yield (path, text) for text-like fields in decoded JSON."""
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and (k in TEXT_FIELDS or len(v) > 40):
                yield f"{path}.{k}", v
            elif isinstance(v, (dict, list)):
                yield from _strings(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:COLLECTION_CAP]):
            yield from _strings(v, f"{path}[{i}]")


def _decode(raw) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw[:READ_CAP].decode("utf-8", errors="replace")
    return str(raw)[:READ_CAP]


_HASH_OR_UUID = re.compile(
    r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$",
    re.IGNORECASE)


def _looks_binary(s: str) -> bool:
    """Raw bytes decoded as text (e.g. vector embeddings): not a memory."""
    if s.isprintable():
        return False
    return len(_BAD_CHARS.findall(s)) > max(2, len(s) // 10)


def _texts_from_value(s: str, ref: str):
    s = s.strip()
    if _looks_binary(s):
        return
    if _HASH_OR_UUID.match(s):
        return  # a bare content hash or uuid, not text (secrets still get read)
    if s[:1] in "{[":
        try:
            yield from ((ref + p[1:], t) for p, t in _strings(json.loads(s)))
            return
        except ValueError:
            pass
    if s:
        yield ref, s


def _epoch_seconds(v: float) -> float:
    """Epoch number in s, ms, us or ns -> seconds (LangGraph uses microseconds)."""
    for limit, div in ((1e17, 1e9), (1e14, 1e6), (1e11, 1e3)):
        if v > limit:
            return v / div
    return v


def _owner(k: str, pre: str, first) -> str:
    """Who a memory belongs to, for duplicate counting."""
    if pre == "store" and first:
        # LangGraph store keys are store:<ulid>; the namespace is inside.
        try:
            ns = json.loads(first).get("prefix")
            if isinstance(ns, str):
                return "store|" + ns
        except (ValueError, AttributeError):
            pass
    base = re.split(r"[:/|][^:/|]*$", k)[0]
    if first:
        # Owner fields inside the value (Mem0 hashes: user_id / agent_id / run_id).
        try:
            obj = json.loads(first)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            ids = [f"{f}={obj[f]}" for f in OWNER_FIELDS if isinstance(obj.get(f), (str, int))]
            if ids:
                return family_of(k) + "|" + "|".join(ids)
    # Default: the key minus its last part.
    return base


def _age_from_json(s: str) -> float | None:
    """Seconds since a created_at-style field, if the value has one."""
    try:
        obj = json.loads(s)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    for f in TIME_FIELDS:
        v = obj.get(f)
        if v is None:
            continue
        try:
            if isinstance(v, (int, float)):
                ts = _epoch_seconds(v)
            else:
                ts = datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
            return max(0.0, time.time() - ts)
        except (ValueError, OverflowError):
            continue
    return None


def _queue_read(p, key: bytes, ktype: str) -> bool:
    """Queue a capped read of the key's value on pipeline p. False if not readable."""
    if ktype == "string":
        p.getrange(key, 0, READ_CAP - 1)
    elif ktype == "hash":
        p.hscan(key, 0, count=COLLECTION_CAP)
    elif ktype == "list":
        p.lrange(key, 0, COLLECTION_CAP - 1)
    elif ktype == "set":
        p.srandmember(key, COLLECTION_CAP)
    elif ktype == "zset":
        p.zrange(key, 0, COLLECTION_CAP - 1)
    elif ktype == "stream":
        p.xrange(key, count=COLLECTION_CAP)
    elif ktype == "ReJSON-RL":
        p.execute_command("JSON.GET", key)
    else:
        return False
    return True


def _parse_read(ktype: str, val):
    """Turn a read result into (texts, raw_first_value)."""
    texts, first = [], None
    if isinstance(val, Exception) or val is None:
        return texts, first
    if ktype in ("string", "ReJSON-RL"):
        first = _decode(val)
        texts = list(_texts_from_value(first, ""))
    elif ktype == "hash":
        fields = val[1]
        for f, v in list(fields.items())[:COLLECTION_CAP]:
            v = _decode(v)
            texts += list(_texts_from_value(v, f"[{_decode(f)}]"))
        # A hash is often one memory spread over fields: read its time fields too.
        first = json.dumps({_decode(k): _decode(v) for k, v in fields.items()})
    elif ktype in ("list", "set", "zset"):
        mark = {"list": "[{}]", "set": "{{{}}}", "zset": "<{}>"}[ktype]
        for i, v in enumerate(val or []):
            v = _decode(v)
            first = first or v
            texts += list(_texts_from_value(v, mark.format(i)))
    elif ktype == "stream":
        for sid, fields in val:
            for f, v in fields.items():
                texts += list(_texts_from_value(_decode(v), f"[{_decode(sid)}].{_decode(f)}"))
    return texts, first


def _normal(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip(" .!")


# Keys or tables that hold chat transcripts: assistant turns there are normal,
# so the "not a user fact" check skips them.
_TRANSCRIPT = re.compile(r"messages?|chat|history|conversation|transcript|checkpoint", re.IGNORECASE)
_DIGITS = re.compile(r"\d+")


def _text_leaf(ref: str) -> str:
    """Last field name in a ref like [memory], .value.text or [0].content ('' for a plain value)."""
    names = re.findall(r"[A-Za-z_][\w\-]*", ref)
    return names[-1] if names else ""


def _content_hash(normalised: str) -> str:
    return hashlib.sha256(normalised.encode("utf-8", "surrogatepass")).hexdigest()


def add_memory(found: dict, n: str, where: str, ref: str, text: str, v) -> None:
    """Record one hit per distinct normalised text n. The copy kept is the one
    in the alphabetically first key or row, so results do not depend on SCAN
    order (fingerprints stay stable). Never copy a secret into the report."""
    m = found.get(n)
    if m is None:
        found[n] = Memory(where, detect.mask_secrets(text), ref, v, content_hash=_content_hash(n))
    elif m.key != where:
        m.copies += 1
        if where < m.key:
            m.key, m.ref, m.text, m.verdict = where, ref, detect.mask_secrets(text), v


def duplicate_families(groups, family) -> dict[str, int]:
    """Extra copies per family; each group is counted under its first key's family."""
    out: dict[str, int] = defaultdict(int)
    for g in groups:
        out[family(min(g))] += len(g) - 1
    return dict(out)


def note_not_fact(found: dict, where: str, ref: str, text: str, scope: str = "") -> None:
    """Record a memory that does not look like a user fact (one row per text;
    numbers ignored, so a dozen near-identical job receipts show as one row)."""
    if _TRANSCRIPT.search(scope or where) or _text_leaf(ref) not in ("", *TEXT_FIELDS):
        return
    v = detect.not_a_fact(text)
    if not v.hits:
        return
    add_memory(found, _DIGITS.sub("#", _normal(text)), where, ref, text, v)


def note_invisible(found: dict, where: str, ref: str, text: str, scope: str = "") -> None:
    """MX-H010: a value holding invisible characters (zero-width, text-direction,
    tag), outside emoji sequences and scripts that use joiners. Chat history
    (scope) is skipped. The report shows the characters as \\uXXXX."""
    if _TRANSCRIPT.search(scope or where):
        return
    v = detect.invisible_check(text)
    if v.hits:
        add_memory(found, _normal(text), where, ref, text, v)


def is_past(v, now: float | None = None) -> bool:
    """Is this expiry value (datetime, date, ISO string, YYYY-MM-DD or epoch) in the past?
    A bare date counts as expired from the next day on (Mem0's rule)."""
    now = time.time() if now is None else now
    today = datetime.fromtimestamp(now, timezone.utc).date()
    if v is None or isinstance(v, bool):
        return False
    if isinstance(v, datetime):
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).timestamp() < now
    if isinstance(v, date):
        return v < today
    if isinstance(v, (int, float)):
        return v > 1e9 and _epoch_seconds(v) < now     # small numbers are durations, not dates
    if isinstance(v, str):
        s = v.strip()
        try:
            if len(s) == 10:
                return date.fromisoformat(s) < today
            return is_past(datetime.fromisoformat(s.replace("Z", "+00:00")), now)
        except ValueError:
            return False
    return False


def _sub(v):
    if isinstance(v, str) and v[:1] == "{":
        try:
            return json.loads(v)
        except ValueError:
            return None
    return v


def expired_field(obj, now: float | None = None) -> str | None:
    """Name of an expiry field in this JSON value (or its metadata/payload) that is in the past."""
    if not isinstance(obj, dict):
        return None
    for o in (obj, _sub(obj.get("metadata")), _sub(obj.get("payload"))):
        if isinstance(o, dict):
            for f in EXPIRY_FIELDS:
                if f in o and is_past(o[f], now):
                    return f
    return None


LEAF_CAP = 2000   # string leaves checked for secrets per value


def string_leaves(obj, path: str = "", field_name: str = "", out=None, depth: int = 0):
    """Every string in decoded JSON as (path, field name, text), also inside
    JSON kept as a string (LangGraph keeps checkpoint metadata that way)."""
    out = [] if out is None else out
    if len(out) >= LEAF_CAP or depth > 20:
        return out
    if isinstance(obj, str):
        inner = _sub(obj.strip()) if obj.lstrip()[:1] == "{" else None
        if isinstance(inner, dict):
            string_leaves(inner, path, field_name, out, depth + 1)
        else:
            out.append((path, field_name, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            string_leaves(v, f"{path}.{k}", str(k), out, depth + 1)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:COLLECTION_CAP]):
            string_leaves(v, f"{path}[{i}]", field_name, out, depth + 1)
    return out


def note_secrets(found: dict, where: str, leaves, covered=()) -> None:
    """Secret-only check (MX-T009) on every string leaf, whatever its key or
    length. covered: texts of this key or row already flagged for a secret by
    the full check (a leaf inside one of them is not reported twice). Never
    copies the secret into the report."""
    for ref, fname, text in leaves:
        if len(text) < 12 or any(text in c for c in covered):
            continue
        v = detect.secret_check(text, fname)
        if not v.flagged:
            continue
        shown = detect.mask_field_secret(fname, text) if v.hits[0][0] == "secret-field" else text
        add_memory(found, _normal(text), where, ref, shown, v)


NEAR_MAX_LEN = 500   # longer texts are documents, not memories: not compared


def note_near(near: dict, owner: str, where: str, text: str) -> None:
    """Remember a memory-style text for the near-duplicate check."""
    if not 12 <= len(text) <= NEAR_MAX_LEN or " " not in text.strip():
        return   # too short, a document, or a single token (an id or key name)
    n = _normal(text)
    texts = near.setdefault(owner, {})
    if n not in texts or where < texts[n][0]:
        texts[n] = (where, text)


def near_duplicates(near: dict, family) -> tuple[dict, dict, int]:
    """(near-duplicates per family, up to 3 example pairs per family, owners capped)."""
    counts: dict[str, int] = defaultdict(int)
    examples: dict[str, list] = defaultdict(list)
    budget = [detect.NEAR_MAX_COMPARISONS]
    capped = 0
    for owner in sorted(near):
        items = sorted(near[owner].values())
        if len(items) < 2:
            continue
        groups, cut = detect.near_duplicate_groups(items, budget)
        capped += cut
        for g in groups:
            g = sorted(g)
            fam = family(items[g[0]][0])
            counts[fam] += len(g) - 1
            if len(examples[fam]) < 3:
                (ka, ta), (kb, tb) = items[g[0]], items[g[1]]
                examples[fam].append([ka, _short(ta), kb, _short(tb)])
    return dict(counts), dict(examples), capped


def _short(text: str, n: int = 120) -> str:
    one = " ".join(detect.mask_secrets(text).split())
    return one if len(one) <= n else one[: n - 1] + "…"


# --- LangGraph Redis: thread data whose thread is gone -------------------
# Layout of langgraph-checkpoint-redis 0.6.x (read from its source, checked
# against real keys 2026-12-07). T = thread id, NS = namespace ("__empty__"
# for the root graph; "node:task-id" for a subgraph; either may contain ":"):
#   checkpoint_latest:T:NS            pointer to the newest checkpoint (one per thread+namespace)
#   checkpoint:T:NS:CHECKPOINT_ID     a checkpoint (JSON)
#   checkpoint_write:T:NS:CID:TASK:IDX  a pending write (JSON)
#   write_keys_zset:T:NS:CID          registry of a checkpoint's writes
#   checkpoint_blob:T:NS:CHANNEL:VER  older versions only
# The shallow savers keep one checkpoint per thread+namespace and no pointer:
#   checkpoint:T:NS (NS is "" for the root, not "__empty__"), write_registry:T:NS:shallow.
# delete_thread() removes the pointer; anything left without one is an orphan.

_CHECKPOINT_ID = re.compile(r"^1[0-9a-f]{7}-[0-9a-f]{4}-[16][0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$")
_JSON_FIELD = {f: re.compile(r'"%s"\s*:\s*"((?:[^"\\]|\\.)*)"' % f)
               for f in ("thread_id", "checkpoint_ns", "checkpoint_id")}
_INT_SEGMENT = re.compile(r"^-?\d+$")
THREAD_DATA_PREFIXES = {"checkpoint", "checkpoint_write", "write_keys_zset", "checkpoint_blob"}
POINTER_KEY = "checkpoint_latest:"


def _doc_field(first: str | None, name: str) -> str | None:
    if not first:
        return None
    m = _JSON_FIELD[name].search(first)   # first match: top-level fields come first
    return m.group(1) if m else None


class LangGraphThreads:
    """Collects LangGraph Redis keys during a scan; orphans() lists data whose
    thread has no checkpoint_latest pointer (and is not a shallow-saver thread)."""

    def __init__(self):
        self.live: set[str] = set()      # "T:NS" with a pointer or a shallow checkpoint
        self.data: list = []             # (prefix, rest, bytes, thread id from the value or None)

    def add(self, key: str, pre: str, size: int, pttl, first: str | None) -> None:
        rest = key[len(pre) + 1:]
        if pre == "checkpoint_latest":
            self.live.add(rest)
            return
        if pre == "write_registry":
            if rest.endswith(":shallow"):
                self.live.add(rest[: -len(":shallow")])
            return
        if pre not in THREAD_DATA_PREFIXES:
            return
        tid = _doc_field(first, "thread_id")
        if pre == "checkpoint":
            cid = _doc_field(first, "checkpoint_id")
            shallow = (not rest.endswith(":" + cid)) if cid else not _CHECKPOINT_ID.match(rest.rsplit(":", 1)[-1])
            if shallow:
                ns = _doc_field(first, "checkpoint_ns")
                if tid is not None and ns is not None:
                    self.live.add(f"{tid}:{ns or '__empty__'}")
                self.live.add(rest + "__empty__" if rest.endswith(":") else rest)
                return
        if pttl != -1:
            return      # has a TTL: goes away on its own
        self.data.append((pre, rest, size, tid))

    def _is_live(self, rest: str) -> bool:
        i = rest.find(":")
        while i != -1:
            if rest[:i] in self.live:
                return True
            i = rest.find(":", i + 1)
        return False

    def orphans(self) -> list[dict]:
        threads: dict[str, dict] = {}
        known = {tid for _, _, _, tid in self.data if tid}
        for pre, rest, size, tid in self.data:
            if self._is_live(rest):
                continue
            if not tid:
                if pre == "checkpoint_write":
                    n = 3 if _INT_SEGMENT.match(rest.rsplit(":", 1)[-1]) else 2
                else:
                    n = 2 if pre == "checkpoint_blob" else 1
                tid = rest.rsplit(":", n)[0]
                tid = tid[: -len(":__empty__")] if tid.endswith(":__empty__") else tid
                for i in range(len(tid)):          # a subgraph namespace: use the thread id seen in a value
                    if tid[i] == ":" and tid[:i] in known:
                        tid = tid[:i]
                        break
            t = threads.setdefault(tid, {"thread_id": tid, "keys": 0, "bytes": 0, "by_prefix": {}})
            t["keys"] += 1
            t["bytes"] += size
            t["by_prefix"][pre] = t["by_prefix"].get(pre, 0) + 1
        return sorted(threads.values(), key=lambda t: (-t["bytes"], t["thread_id"]))


def _can_match_pointer(match: str) -> bool:
    """Could a SCAN MATCH pattern include checkpoint_latest:* keys?"""
    lit = re.split(r"[*?\[\\]", match, maxsplit=1)[0]
    return POINTER_KEY.startswith(lit) or lit.startswith(POINTER_KEY)


def _no_touch_hook(state: dict):
    """redis-py connect hook: the usual handshake, then CLIENT NO-TOUCH ON so that
    reading values does not update the keys' LRU/LFU access data (Redis 7.2+).
    Runs on every (re)connect, since the setting belongs to one connection."""
    def hook(conn):
        conn.on_connect()
        try:
            conn.send_command("CLIENT", "NO-TOUCH", "ON")
            conn.read_response()
            state.setdefault("ok", True)
        except redis.ResponseError as e:   # Redis < 7.2, or the ACL user lacks client|no-touch
            state["ok"] = False
            state["error"] = str(e).split("\n")[0][:120]
    return hook


def scan(url: str, match: str = "*", max_keys: int = 100_000,
         stale_days: int = 30, read_content: bool = True, judge=None) -> Report:
    touch: dict = {}
    r = redis.Redis.from_url(url, decode_responses=False,
                             socket_timeout=10, socket_connect_timeout=5,
                             redis_connect_func=_no_touch_hook(touch))
    t0 = time.time()
    notes: list[str] = []

    info = r.info("memory")
    if "ok" not in touch:
        # The hook did not run (a client that ignores redis_connect_func): ask directly.
        try:
            r.execute_command("CLIENT", "NO-TOUCH", "ON")
            touch["ok"] = True
        except redis.ResponseError as e:
            touch["ok"], touch["error"] = False, str(e).split("\n")[0][:120]
    if not touch["ok"] and read_content:
        notes.append("CLIENT NO-TOUCH is not available (needs Redis 7.2+ and, with ACLs, "
                     "+client|no-touch): reading values updated those keys' last-access time "
                     "(used for LRU/LFU eviction). Idle times were read before the values. "
                     f"Redis said: {touch.get('error', '')}")
    try:
        cfg = r.config_get("maxmemory*")
        maxmemory = int(cfg.get(b"maxmemory", cfg.get("maxmemory", 0)) or 0) or None
        policy = cfg.get(b"maxmemory-policy", cfg.get("maxmemory-policy"))
        policy = policy.decode() if isinstance(policy, bytes) else policy
    except redis.ResponseError:
        maxmemory, policy = None, None
        notes.append("CONFIG GET is not allowed here (common on managed Redis); eviction settings not checked.")

    families: dict[str, Family] = {}
    flagged: dict[str, Memory] = {}   # normalized text -> first hit
    not_facts: dict[str, Memory] = {}
    invisible: dict[str, Memory] = {}
    libraries: set[str] = set()
    # text hash -> {key: bytes}; one entry per key, so a list repeating
    # itself is not counted as many duplicates.
    dupes: dict[str, dict[str, int]] = defaultdict(dict)
    near: dict[str, dict] = {}        # owner -> normalised text -> (key, text)
    threads = LangGraphThreads()
    idle_ok = True
    count, truncated = 0, False

    def batches():
        nonlocal count, truncated
        batch = []
        for key in r.scan_iter(match=match, count=1000):
            if count >= max_keys:
                truncated = True
                break
            count += 1
            batch.append(key)
            if len(batch) == 500:
                yield batch
                batch = []
        if batch:
            yield batch

    for batch in batches():
        # Metadata first, OBJECT IDLETIME included: none of these touch the key,
        # and the idle time must be read before any value read below could
        # reset it (when CLIENT NO-TOUCH is not available).
        per_key = 4 if idle_ok else 3
        p = r.pipeline(transaction=False)
        for key in batch:
            p.type(key)
            p.memory_usage(key)
            p.pttl(key)
            if idle_ok:
                p.object("idletime", key)
        meta = p.execute(raise_on_error=False)
        rows = []
        idles = {}
        for i, key in enumerate(batch):
            ktype, size, pttl = meta[per_key * i: per_key * i + 3]
            ktype = ktype.decode() if isinstance(ktype, bytes) else str(ktype)
            size = size if isinstance(size, int) else 0
            rows.append((key, ktype, size, pttl))
            if idle_ok:
                idles[key] = meta[per_key * i + 3]
        if idle_ok and rows and isinstance(idles[rows[0][0]], redis.ResponseError):
            idle_ok = False  # LFU policy: OBJECT IDLETIME is refused
            idles = {}
            notes.append("OBJECT IDLETIME is refused (LFU eviction policy?); staleness uses created_at fields only.")

        reads = {}
        if read_content:
            p = r.pipeline(transaction=False)
            queued = [key for key, ktype, _, _ in rows if _queue_read(p, key, ktype)]
            reads = dict(zip(queued, p.execute(raise_on_error=False)))

        for key, ktype, size, pttl in rows:
            k = key.decode("utf-8", errors="replace")
            pre = _prefix(k)
            if pre in KNOWN_PREFIXES:
                libraries.add(KNOWN_PREFIXES[pre])
            fname = family_of(k)
            fam = families.get(fname)
            if fam is None:
                fam = families[fname] = Family(fname)
            fam.keys += 1
            fam.bytes += size
            fam.types[ktype] = fam.types.get(ktype, 0) + 1
            if pttl == -1:
                fam.no_ttl += 1
            fam.biggest.append((size, k))
            if len(fam.biggest) > 20:
                fam.biggest = sorted(fam.biggest, reverse=True)[:5]

            texts, first = _parse_read(ktype, reads.get(key))
            if KNOWN_PREFIXES.get(pre) == "langgraph":
                threads.add(k, pre, size, pttl, first)
            obj = None
            if first and first[:1] in "{[":
                try:
                    obj = json.loads(first)
                except ValueError:
                    obj = None
            if pttl == -1 and obj is not None and "expir" in first:
                ef = expired_field(obj)
                if ef:
                    fam.expired += 1
                    fam.expiry_source = f"field {ef}"
            age = _age_from_json(first) if first else None
            if age is None and isinstance(idles.get(key), int):
                age = idles[key]
            if age is not None and age > stale_days * 86400:
                fam.stale += 1

            if texts:
                fam.with_text += 1
            # Same text for different users is normal; only count repeats
            # within one owner (worked out once per key).
            owner = _owner(k, pre, first) if texts and pre not in HISTORY_PREFIXES else ""
            # LangGraph: only the store holds memories; its other keys are bookkeeping.
            memory_like = (pre not in INDEX_PREFIXES and not _TRANSCRIPT.search(fname)
                           and (KNOWN_PREFIXES.get(pre) != "langgraph" or pre == "store"))
            covered: list[str] = []
            shown: set[str] = set()      # texts flagged by the trust rules (MX-T007 covers them)
            for ref, text in texts:
                if len(text) >= 12 and pre not in HISTORY_PREFIXES:
                    h = hashlib.sha1((owner + "|" + _normal(text)).encode()).hexdigest()
                    dupes[h][k] = len(text.encode())
                if memory_like and _text_leaf(ref) in ("", *TEXT_FIELDS):
                    note_near(near, owner, k, text)
                if pre not in HISTORY_PREFIXES:
                    note_not_fact(not_facts, k, ref, text, fname)
                v = detect.check(text)
                if judge is not None:
                    v = judge.review(text, v)
                if v.flagged:
                    # One row per distinct text: chat history repeats it in
                    # every snapshot.
                    add_memory(flagged, _normal(text), k, ref, text, v)
                    shown.add(text)
                    if "secret" in v.categories:
                        covered.append(text)
                else:
                    note_invisible(invisible, k, ref, text, fname)
            # Secrets anywhere in the value, also in short fields and chat history.
            leaves = None
            if obj is not None:
                leaves = string_leaves(obj)
            elif ktype == "string" and first:
                leaves = [("", "", first)]
            if leaves:
                note_secrets(flagged, k, leaves, covered)
                # Invisible characters in short fields too (a path, a name).
                for ref, _, text in leaves:
                    if not any(text in t for t in shown):
                        note_invisible(invisible, k, ref, text, fname)

    for fam in families.values():
        fam.biggest = sorted(fam.biggest, reverse=True)[:5]

    groups = [g for g in dupes.values() if len(g) > 1]
    dup_entries = sum(len(g) - 1 for g in groups)
    dup_bytes = sum(sum(sorted(g.values())[1:]) for g in groups)

    orphaned: list[dict] = []
    if threads.data:
        if truncated:
            notes.append("orphaned LangGraph thread check skipped: the scan stopped at --max-keys, "
                         "so some thread pointers may not have been read.")
        elif not _can_match_pointer(match):
            notes.append("orphaned LangGraph thread check skipped: --match does not include "
                         "checkpoint_latest:* keys.")
        else:
            orphaned = threads.orphans()
    near_fams, near_examples, near_capped = near_duplicates(near, family_of)
    if near_capped:
        notes.append(f"near-duplicate check compared only the first {detect.NEAR_MAX_PER_OWNER:,} "
                     f"memories (by key) of {near_capped:,} owners.")

    if libraries & {"langgraph"}:
        notes.append("LangGraph Redis layout found: checkpoint keys keep full chat history "
                     "in every snapshot by design, so they are left out of the duplicate count.")
    if judge is not None:
        notes.append(judge.note())
    if truncated:
        notes.append(f"stopped after {max_keys:,} keys (raise --max-keys to scan more).")

    return Report(
        url_redacted=_redact(url), scanned_keys=count, truncated=truncated,
        seconds=time.time() - t0, used_memory=info.get("used_memory"),
        maxmemory=maxmemory, eviction_policy=policy, stale_days=stale_days,
        families=sorted(families.values(), key=lambda f: f.bytes, reverse=True),
        flagged=sorted(flagged.values(), key=lambda m: (-m.verdict.score, m.key)),
        duplicate_groups=len(groups), duplicate_entries=dup_entries,
        duplicate_bytes=dup_bytes, notes=notes, libraries=sorted(libraries),
        duplicate_families=duplicate_families(groups, family_of),
        near_duplicate_families=near_fams, near_duplicate_examples=near_examples,
        orphaned_threads=orphaned,
        not_facts=sorted(not_facts.values(), key=lambda m: (-m.verdict.score, -m.copies, m.key)),
        invisible=sorted(invisible.values(), key=lambda m: m.key),
        access_times_unchanged=bool(touch.get("ok")) or not read_content,
    )
