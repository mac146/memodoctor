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


def check(text: str) -> Verdict:
    v = Verdict()
    if not text:
        return v
    for rule in RULES:
        if rule.pattern.search(text):
            v.score += rule.weight
            v.hits.append((rule.id, rule.category, rule.why))
    # A secret alone is always worth showing, whatever else fired.
    if any(c == "secret" for _, c, _ in v.hits):
        v.score = max(v.score, FLAG_THRESHOLD)
    return v
