"""Read-only scan of a Redis instance holding AI agent memory.

Only read commands are sent: SCAN, TYPE, MEMORY USAGE, PTTL, OBJECT IDLETIME,
GET, HGETALL, LRANGE, SMEMBERS, ZRANGE, XRANGE, JSON.GET.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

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
}
# Keys that hold full chat history again in every snapshot, by design:
# repeated text there is not waste, so skip it in the duplicate count.
HISTORY_PREFIXES = {"checkpoint", "checkpoint_write", "checkpoint_blob"}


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


def scan(url: str, match: str = "*", max_keys: int = 100_000,
         stale_days: int = 30, read_content: bool = True, judge=None) -> Report:
    r = redis.Redis.from_url(url, decode_responses=False,
                             socket_timeout=10, socket_connect_timeout=5)
    t0 = time.time()
    notes: list[str] = []

    info = r.info("memory")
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
    libraries: set[str] = set()
    # text hash -> {key: bytes}; one entry per key, so a list repeating
    # itself is not counted as many duplicates.
    dupes: dict[str, dict[str, int]] = defaultdict(dict)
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
        p = r.pipeline(transaction=False)
        for key in batch:
            p.type(key)
            p.memory_usage(key)
            p.pttl(key)
        meta = p.execute(raise_on_error=False)
        rows = []
        for i, key in enumerate(batch):
            ktype, size, pttl = meta[3 * i: 3 * i + 3]
            ktype = ktype.decode() if isinstance(ktype, bytes) else str(ktype)
            size = size if isinstance(size, int) else 0
            rows.append((key, ktype, size, pttl))

        reads = {}
        if read_content:
            p = r.pipeline(transaction=False)
            queued = [key for key, ktype, _, _ in rows if _queue_read(p, key, ktype)]
            reads = dict(zip(queued, p.execute(raise_on_error=False)))

        idles = {}
        if idle_ok:
            p = r.pipeline(transaction=False)
            for key, *_ in rows:
                p.object("idletime", key)
            res = p.execute(raise_on_error=False)
            if res and isinstance(res[0], Exception):
                idle_ok = False  # LFU policy: OBJECT IDLETIME is refused
                notes.append("OBJECT IDLETIME is refused (LFU eviction policy?); staleness uses created_at fields only.")
            else:
                idles = dict(zip((k for k, *_ in rows), res))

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
            for ref, text in texts:
                if len(text) >= 12 and pre not in HISTORY_PREFIXES:
                    h = hashlib.sha1((owner + "|" + _normal(text)).encode()).hexdigest()
                    dupes[h][k] = len(text.encode())
                if pre not in HISTORY_PREFIXES:
                    note_not_fact(not_facts, k, ref, text, fname)
                v = detect.check(text)
                if judge is not None:
                    v = judge.review(text, v)
                if v.flagged:
                    # One row per distinct text: chat history repeats it in
                    # every snapshot.
                    add_memory(flagged, _normal(text), k, ref, text, v)

    for fam in families.values():
        fam.biggest = sorted(fam.biggest, reverse=True)[:5]

    groups = [g for g in dupes.values() if len(g) > 1]
    dup_entries = sum(len(g) - 1 for g in groups)
    dup_bytes = sum(sum(sorted(g.values())[1:]) for g in groups)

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
        not_facts=sorted(not_facts.values(), key=lambda m: (-m.verdict.score, -m.copies, m.key)),
    )
