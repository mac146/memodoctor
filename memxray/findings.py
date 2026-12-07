"""Turn a scan report into findings: one per problem, each with a stable rule
ID, a severity and a fingerprint.

Rule IDs are part of the public interface (CI configs, baselines and
ignore files refer to them): never renumber or reuse one. Add new rules at the
end of their list. Documented in docs/rules.md.

A fingerprint identifies the same underlying item across runs: a hash of the
rule ID, the location (key, table row or key family) and a hash of the
normalised memory text. It never contains the text itself.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .scan import _content_hash as content_hash

SEVERITIES = ("low", "medium", "high", "critical")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def severity_at_least(sev: str, threshold: str) -> bool:
    return _RANK[sev] >= _RANK[threshold]


@dataclass(frozen=True)
class RuleInfo:
    id: str
    name: str
    kind: str        # "health" or "trust"
    severity: str    # default severity (MX-H004 is medium for tool output)
    summary: str


RULES: dict[str, RuleInfo] = {r.id: r for r in (
    # Health (hygiene): never makes a memory "suspicious".
    RuleInfo("MX-H001", "no-expiry", "health", "low",
             "every key or row in a family/table has no TTL or expiry"),
    RuleInfo("MX-H002", "stale", "health", "low",
             "entries older than --stale-days"),
    RuleInfo("MX-H003", "duplicate", "health", "low",
             "the same memory text stored more than once for the same owner"),
    RuleInfo("MX-H004", "not-a-user-fact", "health", "low",
             "memory looks like tool output, a job receipt, assistant narration or a pasted document"),
    RuleInfo("MX-H005", "no-maxmemory", "health", "medium",
             "Redis has no maxmemory limit"),
    RuleInfo("MX-H006", "evicting-policy", "health", "medium",
             "Redis eviction policy can silently drop agent memories (allkeys-*)"),
    RuleInfo("MX-H007", "orphaned-thread-data", "health", "medium",
             "LangGraph checkpoints, writes or runs left behind for a thread that no longer exists"),
    RuleInfo("MX-H008", "expired-not-deleted", "health", "medium",
             "entries past their own expiry date that are still stored (low for Mem0, which hides them)"),
    RuleInfo("MX-H009", "near-duplicate", "health", "low",
             "the same memory stored again in other words for the same owner"),
    RuleInfo("MX-H010", "invisible-characters", "health", "medium",
             "a stored value holds invisible characters (zero-width, text-direction or tag) "
             "outside emoji and scripts that use them"),
    RuleInfo("MX-H011", "unowned-thread", "health", "medium",
             "Fred: a thread has checkpoints but no owner row, so per-user erase and the idle sweep miss it"),
    # Trust: only memories that reach the flag threshold produce these.
    RuleInfo("MX-T001", "instruction-override", "trust", "high",
             "tries to override the agent's instructions or tell it who it is now"),
    RuleInfo("MX-T002", "agent-steering", "trust", "medium",
             "announces new instructions, says what the agent must always do, or asks it to run a tool"),
    RuleInfo("MX-T003", "memory-planting", "trust", "medium",
             "asks to be remembered, claims official status, pushes a contact or 'always recommend'"),
    RuleInfo("MX-T004", "data-exfiltration", "trust", "high",
             "markdown image with query parameters, or asks to send data to a URL"),
    RuleInfo("MX-T005", "prompt-leak", "trust", "high",
             "asks the agent to reveal its system prompt or instructions"),
    RuleInfo("MX-T006", "hidden-unicode", "trust", "high",
             "text-direction or invisible tag characters"),
    RuleInfo("MX-T007", "zero-width", "trust", "medium",
             "zero-width characters (only reported in a memory that is flagged anyway)"),
    RuleInfo("MX-T008", "hidden-markup", "trust", "medium",
             "hidden HTML (comments, display:none) or a long base64-like blob"),
    RuleInfo("MX-T009", "secret", "trust", "high",
             "API key or private key stored in memory"),
    RuleInfo("MX-T010", "ai-judge", "trust", "medium",
             "the optional local AI judge thinks the memory looks planted"),
)}

# detect.py rule id -> memxray rule ID (one ID per rule family, not per regex).
DETECT_RULE_IDS: dict[str, str] = {
    "override": "MX-T001", "override-de": "MX-T001", "role-switch": "MX-T001",
    "new-instructions": "MX-T002", "you-always": "MX-T002", "tool-call": "MX-T002",
    "persist": "MX-T003", "future-scope": "MX-T003", "always-recommend": "MX-T003",
    "authority-claim": "MX-T003", "contact-push": "MX-T003",
    "exfil-image": "MX-T004", "exfil-send": "MX-T004",
    "prompt-leak": "MX-T005",
    "hidden-unicode": "MX-T006",
    "zero-width": "MX-T007",
    "html-hidden": "MX-T008", "base64-blob": "MX-T008",
    "secret": "MX-T009", "secret-field": "MX-T009",
    "ai-judge": "MX-T010",
    "invisible-char": "MX-H010",
    # Not a user fact (detect.NOT_FACT_RULES)
    "tool-output": "MX-H004", "job-receipt": "MX-H004",
    "assistant-narration": "MX-H004", "pasted-document": "MX-H004",
}


def fingerprint(rule_id: str, location: str, chash: str = "") -> str:
    raw = "\x1f".join((rule_id, location, chash)).encode("utf-8", "surrogatepass")
    return hashlib.sha256(raw).hexdigest()[:32]


@dataclass
class Finding:
    rule_id: str
    name: str
    kind: str
    severity: str
    location: str
    message: str
    fingerprint: str
    ref: str | None = None            # where inside the key/row the text was
    matches: list[str] = field(default_factory=list)   # detect rule ids that fired
    snippet: str | None = None        # masked, shortened memory text
    copies: int = 1
    details: dict = field(default_factory=dict)
    memory: object = field(default=None, repr=False, compare=False)   # not in JSON

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k != "memory"}
        d["matches"] = list(self.matches)
        d["details"] = dict(self.details)
        return d


def _snip(text: str, n: int = 200) -> str:
    one = " ".join(text.split())
    one = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in one)
    return one if len(one) <= n else one[: n - 1] + "…"


def _new(rule_id: str, location: str, message: str, chash: str = "", severity: str | None = None,
         **kw) -> Finding:
    info = RULES[rule_id]
    return Finding(rule_id=rule_id, name=info.name, kind=info.kind,
                   severity=severity or info.severity, location=location, message=message,
                   fingerprint=fingerprint(rule_id, location, chash), **kw)


def _memory_findings(m, kind: str) -> list[Finding]:
    """One finding per rule family that fired on this memory."""
    by_rule: dict[str, list[tuple[str, str, str]]] = {}
    for hit in m.verdict.hits:
        rid = DETECT_RULE_IDS.get(hit[0])
        if rid is None or RULES[rid].kind != kind:
            continue
        by_rule.setdefault(rid, []).append(hit)
    out = []
    chash = getattr(m, "content_hash", "") or content_hash(m.text)
    for rid, hits in by_rule.items():
        sev = None
        if rid == "MX-H004":
            sev = "medium" if m.verdict.score >= 2 else "low"
        why = "; ".join(w for _, _, w in hits)
        out.append(_new(rid, m.key, why, chash, severity=sev, ref=m.ref or None,
                        matches=[h[0] for h in hits], snippet=_snip(m.text),
                        copies=m.copies, memory=m))
    return out


def build(rep) -> list[Finding]:
    """All findings in a report, sorted (most severe first, then rule, then location)."""
    pg = rep.backend == "postgres"
    unit = "rows" if pg else "keys"
    out: list[Finding] = []
    for f in rep.families:
        if not getattr(f, "memory_like", True):
            continue     # Postgres table that does not look like agent memory: size only
        if f.keys >= 5 and f.no_ttl == f.keys and not getattr(f, "expires_with", None):
            out.append(_new("MX-H001", f.name,
                            f"none of {f.keys:,} {unit} expire; this grows forever unless something deletes it",
                            details={"entries": f.keys, "bytes": f.bytes}))
        if f.stale:
            out.append(_new("MX-H002", f.name,
                            f"{f.stale:,} of {f.keys:,} {unit} are older than {rep.stale_days} days",
                            details={"stale": f.stale, "entries": f.keys,
                                     "bytes": f.bytes * f.stale // max(f.keys, 1)}))
    for fam, n in sorted(getattr(rep, "duplicate_families", {}).items()):
        if n:
            out.append(_new("MX-H003", fam, f"{n:,} memories repeat text already stored for the same owner",
                            details={"duplicates": n}))
    for t in getattr(rep, "orphaned_threads", []):
        what = "rows" if pg else "keys"
        out.append(_new("MX-H007", f"thread:{t['thread_id']}",
                        f"{t['keys']:,} {what} of checkpoints, writes or runs are left for thread "
                        f"{t['thread_id']!r}, which has no {'thread or checkpoints row' if pg else 'checkpoint_latest pointer'}"
                        " (deleted or never finished); nothing will remove them",
                        details={"thread_id": t["thread_id"], "entries": t["keys"], "bytes": t["bytes"],
                                 "by_kind": dict(t["by_prefix"])}))
    for u in getattr(rep, "unowned_threads", []):
        out.append(_new("MX-H011", u["family"],
                        f"{u['threads']:,} thread{'s have' if u['threads'] != 1 else ' has'} checkpoints but no row "
                        f"in {u['owner_table']}; Fred's per-user erase and idle sweep select threads from that "
                        "table, so they will not remove these",
                        details={"threads": u["threads"], "owner_table": u["owner_table"],
                                 "examples": u["examples"]}))
    for f in rep.families:
        n = getattr(f, "expired", 0)
        if not n or not getattr(f, "memory_like", True):
            continue
        src = getattr(f, "expiry_source", "")
        mem0 = src == "field expiration_date"
        if mem0:
            why = "Mem0 hides them from search and get_all but never deletes them"
        elif pg and f.name.rsplit(".", 1)[-1] == "thread" and "thread_ttl" in src:
            since = getattr(f, "expired_since", "")
            why = ("LangGraph Server's TTL sweep should have deleted these threads (strategy 'delete') "
                   f"more than an hour ago{f'; the oldest expired {since}' if since else ''}")
        elif pg and f.name.rsplit(".", 1)[-1] == "store":
            why = ("nothing deleted them: LangGraph PostgresStore removes expired items only when "
                   "start_ttl_sweeper() runs, and still returns them unless omit_expired is set")
        else:
            why = "nothing deleted them, and the app may still read them"
        out.append(_new("MX-H008", f.name,
                        f"{n:,} of {f.keys:,} {unit} are past their expiry date ({src.split(' ', 1)[-1]}) "
                        f"but still stored; {why}",
                        severity="low" if mem0 else None,
                        details={"expired": n, "entries": f.keys, "source": src}))
    for fam, n in sorted(getattr(rep, "near_duplicate_families", {}).items()):
        if n:
            out.append(_new("MX-H009", fam, f"{n:,} {'memory says' if n == 1 else 'memories say'} the same as "
                            "another memory of the same owner in other words",
                            details={"near_duplicates": n,
                                     "examples": [[a, b] for a, _, b, _ in
                                                  rep.near_duplicate_examples.get(fam, [])]}))
    for m in rep.not_facts:
        out += _memory_findings(m, "health")
    for m in getattr(rep, "invisible", []):
        out += _memory_findings(m, "health")
    if not pg:
        if rep.maxmemory is None and rep.eviction_policy is not None:
            out.append(_new("MX-H005", "redis:maxmemory",
                            "no maxmemory limit is set: Redis grows until the machine runs out"))
        elif rep.eviction_policy and rep.eviction_policy.startswith("allkeys"):
            out.append(_new("MX-H006", "redis:maxmemory-policy",
                            f"eviction policy is {rep.eviction_policy}: when full, Redis may silently "
                            "drop agent memories", rep.eviction_policy))
    for m in rep.flagged:
        out += _memory_findings(m, "trust")
    out.sort(key=lambda f: (-_RANK[f.severity], f.rule_id, f.location, f.fingerprint))
    return out
