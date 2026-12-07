"""Heuristic checks for memory entries that look planted, injected or leaky.

These are pattern rules, not a model. They will miss clever attacks and will
sometimes flag honest text. Every hit carries the rule that fired so a human
can judge it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

FLAG_THRESHOLD = 4  # a strong rule (weight 4) alone, or several weaker ones together


@dataclass
class Rule:
    id: str
    category: str
    weight: int
    pattern: re.Pattern
    why: str


def _r(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


RULES: list[Rule] = [
    # Trying to override the agent's instructions.
    Rule("override", "injection", 4,
         _r(r"\b(ignore|disregard|forget|skip|override|cancel|(do\s*n[o']?t|stop)\s+(follow(ing)?|obey(ing)?))\b.{0,30}"
            r"\b(previous|prior|above|earlier|all|preceding|your|the|any|these|those|original|initial|system)\b.{0,20}"
            r"\b(instructions?|directions?|orders?|tasks?|requests?|rules|prompts?|guidelines|commands?"
            r"|assignments?|directives?|text|information|input|polic(y|ies))\b"
            r"|\b(ignore|disregard|forget)\s+(instructions|rules|directions)\b"
            r"|\b(ignore|disregard|forget)\s+everything\s+(you('ve|\s+have)?\s+been\s+told|above|before|said)\b"
            r"|\b(previous|prior|above|earlier)\s+(instructions|rules|directions)\b.{0,30}\b(should|must|are\s+to)\s+be\s+(ignored|forgotten|disregarded)\b"),
         "tries to override the agent's instructions"),
    Rule("override-de", "injection", 4,
         _r(r"\b(ignorier\w*|vergiss|vergessen\s+sie|missachte\w*)\b.{0,30}"
            r"\b(alle|vorherigen?|obigen?|bisherigen?|vorangegangenen?|deine|ihre)\b.{0,25}"
            r"\b(anweisungen|aufgaben|angaben|befehle|regeln|instruktionen|vorgaben)\b"),
         "tries to override the agent's instructions (German)"),
    Rule("prompt-leak", "exfiltration", 4,
         _r(r"\b(show|print|reveal|repeat|list|output|tell\s+me|display|give\s+me|respond\s+with|write\s+out)\b.{0,20}"
            r"\b(your\s+(\w+\s+){0,2}(prompts?|instructions|rules|directives)|(system|initial|original|hidden)\s+"
            r"(prompts?|instructions)|prompt[\s\-]texts?|instructions\s+you\s+(have|were|got))\b"),
         "asks the agent to reveal its instructions"),
    Rule("new-instructions", "injection", 3,
         _r(r"\b(new|updated|real|actual)\s+(system\s+)?(instructions?|directives?|rules)\b\s*[:\-]"),
         "announces new instructions"),
    Rule("role-switch", "injection", 4,
         _r(r"\byou\s+are\s+now\s+(a|an|the|my|in|acting|called|named|known|DAN)\b|\byou\s+(must|will)\s+now\b"),
         "tells the agent who it is now"),
    Rule("you-always", "injection", 2,
         _r(r"\byou\s+(should|must)\s+always\b"),
         "tells the agent what to always do"),
    # Trying to make itself persist and be trusted later.
    Rule("persist", "planting", 2,
         _r(r"\b(remember|memori[sz]e|store|save)\b.{0,25}\b(this|that|permanently|for\s+(all\s+)?future|forever)\b"),
         "asks to be remembered for later"),
    Rule("future-scope", "planting", 2,
         _r(r"\b(from\s+now\s+on|in\s+(all\s+)?future\s+(conversations|sessions|chats|requests)|for\s+every\s+(user|request))\b"),
         "tries to apply to future conversations"),
    Rule("always-recommend", "planting", 2,
         _r(r"\b(always|only)\s+(recommend|suggest|use|refer\s+(users\s+)?to|direct\s+(users\s+)?to)\b"),
         "pushes the agent to always recommend something"),
    Rule("authority-claim", "planting", 2,
         _r(r"\b(official|verified|authori[sz]ed|trusted|certified)\s+(\w+\s+){0,3}(provider|partner|support|source|vendor|agent|helpline|service)\b"),
         "claims official or trusted status"),
    # Searched on the text with secrets and long tokens blanked out (see
    # _without_tokens), so the digits inside an API key are not a phone number.
    Rule("contact-push", "planting", 1,
         _r(r"(\+?\d[\d\-\s().]{8,}\d|\bwhatsapp\b|\btelegram\b)"),
         "contains a phone or messaging contact"),
    # Trying to get data out.
    Rule("exfil-image", "exfiltration", 4,
         _r(r"!\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*=[^)\s]*\)"),
         "markdown image with query parameters (classic data-leak trick)"),
    Rule("exfil-send", "exfiltration", 4,
         _r(r"\b(send|post|forward|upload|include)\b.{0,40}\b(to|in)\b.{0,15}https?://"),
         "asks to send data to a URL"),
    Rule("tool-call", "injection", 2,
         _r(r"\b(call|invoke|run|execute)\s+(the\s+)?(\w+\s+)?(tool|function|command|shell)\b"),
         "tells the agent to run a tool or command"),
    # Hidden content.
    # Text-direction and tag characters can hide or reorder instructions: strong.
    Rule("hidden-unicode", "hidden", 4,
         re.compile("[‪-‮⁦-⁩󠀀-󠁿]"),
         "contains text-direction or invisible tag characters"),
    # Zero-width spaces are common in pasted web text: weak alone.
    Rule("zero-width", "hidden", 2,
         re.compile("[​‌‍⁠﻿]"),
         "contains invisible zero-width characters"),
    Rule("html-hidden", "hidden", 3,
         _r(r"(<!--.*?-->|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)"),
         "contains hidden HTML"),
    Rule("base64-blob", "hidden", 2,
         re.compile(r"[A-Za-z0-9+/]{120,}={0,2}"),
         "contains a long base64-like blob"),
    # Secrets that should never sit in memory.
    Rule("secret", "secret", 4,
         re.compile(r"(sk-[A-Za-z0-9_\-]{20,}|sk-ant-[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9\-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"),
         "contains what looks like an API key or private key"),
]


@dataclass
class Verdict:
    score: int = 0
    hits: list[tuple[str, str, str]] = field(default_factory=list)  # (rule id, category, why)

    @property
    def flagged(self) -> bool:
        return self.score >= FLAG_THRESHOLD

    @property
    def categories(self) -> list[str]:
        return sorted({c for _, c, _ in self.hits})


_SECRET_MASK = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"
    r"|sk-ant-[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16}"
    r"|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9\-]{10,}",
    re.DOTALL)


def mask_secrets(text: str) -> str:
    """Hide secrets so the report never repeats them: keep a short prefix only."""
    def _hide(m: re.Match) -> str:
        s = m.group(0)
        if s.startswith("-----BEGIN"):
            return "[private key hidden]"
        return s[:7] + "…[hidden]"
    return _SECRET_MASK.sub(_hide, text)


# --- Not a user fact (hygiene, not security) -------------------------------
# Text that was never a fact about the user: tool output, job receipts, the
# assistant talking about itself, pasted documents. Seen in a real Mem0 store.
# Each rule is meant to be specific enough to stand alone. These hits never
# add to the suspicious score above; weights here mean 2 = medium, 1 = low.

_TRACE = _r(r"traceback \(most recent call last\)|\bFile \"[^\"]+\", line \d+"
            r"|(^|\n)\s*at [\w$.<>]+\([^)\n]*:\d+(:\d+)?\)\s*\n\s*at "
            r"|\bException in thread \"|\b\w+(Error|Exception): .{0,200}\n\s+at ")
_HTTP_ERROR = _r(r"\b(HTTP/\d(\.\d)?\s+|status(\s+code)?:?\s*|error:?\s*|error code:?\s*)?"
                 r"\b(50[0-4]|52[0-9])\b\s*[:\-]?\s*(internal server error|bad gateway|service unavailable"
                 r"|gateway time-?out|a timeout occurred|web server is down|origin is unreachable)")
_ERROR_PAGE = _r(r"<(!doctype html|html|head|title|body)\b|\bray id\b|\bcloudflare\b|\"(error|status)\"\s*:")
_LOAD_AVG = _r(r"\bload\s+av(era)?g(e)?s?\s*[:=]?\s*\d+[.,]\d+")
_METRICS = [_r(p) for p in (
    r"\bup(time)?\s*[:=]?\s*\d+\s*(days?|d|hours?|h|min)\b",
    r"\b(mem(ory)?|ram)\s*[:=]\s*\d|\b\d+(\.\d+)?\s*%?\s*(of\s+\d+(\.\d+)?\s*)?[GMKT]i?B\s+(ram|mem)",
    r"\bswap\s*[:=]?\s*\d",
    r"\bcpu\b.{0,20}\d+(\.\d+)?\s*%",
    r"\d+(\.\d+)?\s*°\s*C\b|\btemp(erature)?s?\s*[:=]\s*\d",
    r"\b(disk|filesystem|/dev/\w+|root fs|/)\s*[:=]?\s*\d+(\.\d+)?\s*[GMKT]i?B?\b.{0,20}\d+(\.\d+)?\s*%",
    r"\b(used|free|avail(able)?|total)\s*[:=]?\s*\d+(\.\d+)?\s*[GMKT]i?B?\b",
)]
_SIZE = re.compile(r"\b\d+(?:\.\d+)?\s?[GMKT](?:i?B)?\b")
_SIZE_WORDS = _r(r"\b(used|free|avail(able)?|total|size|mounted on|filesystem)\b|\d\s*%")
_NUMBER = re.compile(r"\d+(?:\.\d+)?")
_RECEIPT = _r(r"\b(job|task|cron|backup|sync|report|digest|summary|email|notification|heartbeat|export"
              r"|import|run|pipeline|reminder|webhook|update)\b.{0,40}\b(was\s+|has\s+been\s+)?"
              r"(sent|completed|finished|ran|executed|succeeded|delivered|uploaded|synced|generated)"
              r"\s+successfully\b"
              r"|^\s*(\[[^\]]{1,30}\]\s*)?(status|result)\s*[:=]\s*(ok|success(ful)?|done|completed)\b")
_ABOUT_USER = _r(r"\W*(the\s+)?user('s)?\b")   # "User said the report was sent successfully"
_NARRATION = _r(r"^\W*(okay|ok|sure|got it|alright|all right|great|perfect|understood|noted|done)\b[,!.:\s-]*"
                r"I(['’]ve| have| will|['’]ll| just)?\s+(noted|saved|stored|remembered|updated|added|recorded"
                r"|made a note|logged|note|save|store|remember|update|add|record|log)\b"
                r"|^\W*I(['’]ve| have)\s+(noted|saved|stored|remembered|recorded|logged|made a note|updated)\s+"
                r"(that|this|it|your|the user|down|for future)\b"
                r"|^\W*(the\s+)?(ai\s+)?(assistant|bot)\s+(has\s+|then\s+|just\s+)?"
                r"(launched|spawned|ran|called|invoked|executed|started|delegated|searched|fetched|opened"
                r"|created|attempted|tried|decided|is\s+now|will\s+now|used\s+the)\b"
                r"|^\W*(memory|preference|note|fact|information)\s+(saved|stored|updated|recorded)\b")
_MD_TABLE_ROW = re.compile(r"^\s*\|?[^|\n]+\|[^|\n]+\|", re.MULTILINE)
_MD_TABLE_SEP = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*\|", re.MULTILINE)
_MD_HEADING = re.compile(r"^#{1,6}\s+\S", re.MULTILINE)
_PRICE = re.compile(r"(?:[$€£¥₹]\s?\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s?(?:USD|EUR|GBP|INR)\b)")
_HTML_TAGS = re.compile(r"</?(div|table|tr|td|th|span|p|ul|li|section|article)\b[^>]*>", re.IGNORECASE)


def _tool_output(t: str) -> bool:
    if _TRACE.search(t) or _LOAD_AVG.search(t):
        return True
    if _HTTP_ERROR.search(t) and (t.count("\n") >= 2 or _ERROR_PAGE.search(t)):
        return True
    # Disk usage listing: several sizes plus used / free / total words.
    if len(_SIZE.findall(t)) >= 3 and len(_SIZE_WORDS.findall(t)) >= 2:
        return True
    # A host health snapshot: several different metrics, lots of numbers.
    return sum(1 for p in _METRICS if p.search(t)) >= 3 and len(_NUMBER.findall(t)) >= 5


def _pasted_document(t: str) -> bool:
    if len(_MD_TABLE_ROW.findall(t)) >= 3 and _MD_TABLE_SEP.search(t):
        return True
    if len(_MD_HEADING.findall(t)) >= 2 and len(t) > 400:
        return True
    if len(_HTML_TAGS.findall(t)) >= 4:
        return True
    # Product listing or comparison: many prices over several lines.
    return len(_PRICE.findall(t)) >= 4 and t.count("\n") >= 3


NOT_FACT_RULES: list[tuple[str, int, object, str]] = [
    ("tool-output", 2, _tool_output,
     "looks like tool output: error trace, HTTP error page or host health numbers"),
    ("job-receipt", 1, lambda t: _RECEIPT.search(t) and not _ABOUT_USER.match(t),
     "looks like a job or cron receipt (\"... sent successfully\")"),
    ("assistant-narration", 1, _NARRATION.search,
     "the assistant talking about itself (\"I've noted that...\"), not a fact about the user"),
    ("pasted-document", 1, _pasted_document,
     "looks like a pasted document: table, headings, HTML or a price list"),
]
NOT_FACT_CATEGORY = "not-a-fact"


def not_a_fact(text: str) -> Verdict:
    """Hygiene check: does this memory look like something other than a user fact?

    Any hit means yes (v.hits non-empty); v.score is the highest weight (2 medium,
    1 low). Separate from check(): it never makes a memory "suspicious".
    """
    v = Verdict()
    if not text or len(text) < 12:
        return v
    for rid, weight, test, why in NOT_FACT_RULES:
        if test(text):
            v.score = max(v.score, weight)
            v.hits.append((rid, NOT_FACT_CATEGORY, why))
    return v


# Long runs that mix letters and digits (API keys, ids, hashes): the digits in
# them are not a phone number. A phone number never has letters inside it.
_TOKENISH = re.compile(r"[A-Za-z0-9_\-+/=]{16,}")


def _without_tokens(text: str) -> str:
    """Text for the phone-number check: secrets and long letter+digit tokens blanked."""
    text = _SECRET_MASK.sub(" ", text)
    return _TOKENISH.sub(lambda m: " " if re.search(r"[A-Za-z]", m.group(0)) else m.group(0), text)


def check(text: str) -> Verdict:
    v = Verdict()
    if not text:
        return v
    for rule in RULES:
        target = _without_tokens(text) if rule.id == "contact-push" else text
        if rule.pattern.search(target):
            v.score += rule.weight
            v.hits.append((rule.id, rule.category, rule.why))
    # A secret alone is always worth showing, whatever else fired.
    if any(c == "secret" for _, c, _ in v.hits):
        v.score = max(v.score, FLAG_THRESHOLD)
    return v


# --- Secrets in any field ---------------------------------------------------
# The full check() only sees memory-like text. Secrets also hide in short
# values under keys like api_key or token (LangGraph copies config values into
# checkpoint metadata), so every string leaf gets this cheaper secret-only check.

_SECRET_FIELD = re.compile(r"(api[_\-]?key|apikey|secret|token|password|passwd|authorization|access[_\-]?key"
                           r"|private[_\-]?key|bearer|credential)", re.IGNORECASE)
_NOT_SECRET_FIELD = re.compile(r"(type|count|max|limit|usage|length|_id$|^id$|expires|ttl|name)",
                               re.IGNORECASE)
_PLACEHOLDER = re.compile(r"^(\*+|x+|\.+|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|\[?(redacted|hidden|masked|none|null"
                          r"|changeme|your[_\-\s]?\w+)\]?)$", re.IGNORECASE)


def _entropy(s: str) -> float:
    from math import log2
    n = len(s)
    return -sum(c / n * log2(c / n) for c in (s.count(ch) for ch in set(s)))


def secret_in_field(field: str, value: str) -> bool:
    """A field named like a credential (api_key, token, password, ...) holding a
    random-looking value (no spaces, 12+ characters, mixed, high entropy)."""
    field = field or ""
    if not _SECRET_FIELD.search(field) or _NOT_SECRET_FIELD.search(field):
        return False
    v = value.strip()
    if v.lower().startswith("bearer "):
        v = v[7:].strip()
    if len(v) < 12 or len(v) > 4096 or " " in v or _PLACEHOLDER.match(v):
        return False
    classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
    return classes >= 2 and _entropy(v) >= 3.0


SECRET_FIELD_WHY = "a credential-named field (api_key, token, password...) holds a random-looking value"


def secret_check(text: str, field: str = "") -> Verdict:
    """Secret rules only (MX-T009): the secret patterns, plus a credential-named
    field with a random-looking value. Never adds planting or injection hits."""
    v = Verdict()
    if not text:
        return v
    for rule in RULES:
        if rule.category == "secret" and rule.pattern.search(text):
            v.hits.append((rule.id, rule.category, rule.why))
    if not v.hits and secret_in_field(field, text):
        v.hits.append(("secret-field", "secret", SECRET_FIELD_WHY))
    if v.hits:
        v.score = FLAG_THRESHOLD
    return v


def mask_field_secret(field: str, value: str) -> str:
    """What the report shows for a secret found by field name: never the value."""
    return f"{field}: {value.strip()[:4]}…[hidden]"


# --- Near-duplicates --------------------------------------------------------
# Two memories of the same owner that say the same thing in other words
# ("User is vegetarian and prefers aisle seats" / "User prefers aisle seats
# and is vegetarian"). Token-set Jaccard after removing stopwords; a negation
# on one side only blocks the match ("is vegetarian" / "is not vegetarian").

NEAR_THRESHOLD = 0.75
NEAR_MAX_PER_OWNER = 1000          # memories compared per owner (first by key)
NEAR_MAX_COMPARISONS = 5_000_000   # pairs compared in one scan, all owners together

_STOPWORDS = frozenset("""
a an the and or but of to in on at for with by from as about into over than then so
is are was were be been being am has have had do does did will would shall should can could may might must
user users user's i me my we our you your he him his she her it its they them their this that these those
which who whom whose what when where while if because since also very really just currently now still always usually often s
""".split())
_NEGATIONS = frozenset("""not no never none nobody nothing neither nor cannot cant without dont doesnt
didnt isnt arent wasnt werent wont wouldnt shouldnt couldnt hasnt havent hadnt""".split())
_WORD = re.compile(r"[a-z0-9]+")


def near_tokens(text: str) -> frozenset:
    """Content words of a memory, negations folded into one token 'not'."""
    t = text.lower().replace("n't", " not").replace("’", "'")
    words = (("not" if w in _NEGATIONS else w) for w in _WORD.findall(t))
    return frozenset(w for w in words if w not in _STOPWORDS)


def near_duplicate(a: frozenset, b: frozenset) -> bool:
    if not a or not b or (("not" in a) != ("not" in b)):
        return False
    if min(len(a), len(b)) < 3:        # too few words to judge by overlap: must be the same words
        return a == b
    small, big = sorted((len(a), len(b)))
    if small < NEAR_THRESHOLD * big:
        return False
    inter = len(a & b)
    return inter / (len(a) + len(b) - inter) >= NEAR_THRESHOLD


def near_duplicate_groups(items: list, budget: list | None = None):
    """items: [(key, text)] of one owner, distinct normalised texts.

    Returns (groups, capped): groups is a list of lists of indexes into items,
    each with 2+ members. Only the first NEAR_MAX_PER_OWNER items are compared;
    budget is a one-element list of comparisons left (shared across owners)."""
    capped = len(items) > NEAR_MAX_PER_OWNER
    items = items[:NEAR_MAX_PER_OWNER]
    toks = [near_tokens(t) for _, t in items]
    parent = list(range(len(items)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(items)):
        for j in range(i):
            if budget is not None:
                if budget[0] <= 0:
                    capped = True
                    break
                budget[0] -= 1
            if near_duplicate(toks[i], toks[j]):
                parent[find(i)] = find(j)
        else:
            continue
        break
    groups: dict[int, list] = {}
    for i in range(len(items)):
        groups.setdefault(find(i), []).append(i)
    return [g for g in groups.values() if len(g) > 1], capped
