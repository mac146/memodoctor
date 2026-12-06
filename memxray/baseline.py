"""Baselines and ignore files: accept known findings so CI only fails on new ones.

A baseline file is JSON and holds only fingerprints (hashes), rule IDs,
locations and a free-text reason. It never holds memory text or secrets.

An ignore file (.memxrayignore) is plain text, one entry per line:

    # comment
    3f1c0a...              a fingerprint
    MX-H004                a rule ID, everywhere
    MX-H001 cache:*        a rule ID at locations matching a glob pattern
"""
from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import __version__

BASELINE_VERSION = "1"
DEFAULT_IGNORE_FILE = ".memxrayignore"
_RULE_ID = re.compile(r"^MX-[HT]\d{3}$")
_FP = re.compile(r"^[0-9a-f]{32}$")


class BaselineError(ValueError):
    pass


def write_baseline(path: str, findings, old: dict | None = None) -> int:
    """Write every finding's fingerprint. Reasons already in `old` are kept."""
    old = old or {}
    entries, seen = [], set()
    for f in findings:
        if f.fingerprint in seen:
            continue
        seen.add(f.fingerprint)
        entries.append({"fingerprint": f.fingerprint, "rule_id": f.rule_id,
                        "location": f.location, "reason": old.get(f.fingerprint, {}).get("reason", "")})
    doc = {"tool": "memxray", "baseline_version": BASELINE_VERSION, "tool_version": __version__,
           "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "findings": entries}
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return len(entries)


def load_baseline(path: str) -> dict[str, dict]:
    """fingerprint -> entry. Raises BaselineError on a bad file."""
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as e:
        raise BaselineError(f"cannot read baseline {path}: {e.strerror or e}") from e
    except ValueError as e:
        raise BaselineError(f"baseline {path} is not valid JSON: {e}") from e
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        raise BaselineError(f"baseline {path} has no 'findings' list")
    if str(doc.get("baseline_version", BASELINE_VERSION)) != BASELINE_VERSION:
        raise BaselineError(f"baseline {path} has version {doc.get('baseline_version')!r}; "
                            f"this memxray reads version {BASELINE_VERSION}")
    out = {}
    for e in doc["findings"]:
        if isinstance(e, dict) and isinstance(e.get("fingerprint"), str):
            out[e["fingerprint"]] = e
    return out


@dataclass
class IgnoreRules:
    fingerprints: set[str] = field(default_factory=set)
    rules: list[tuple[str, str]] = field(default_factory=list)   # (rule ID, location glob)

    def matches(self, f) -> bool:
        if f.fingerprint in self.fingerprints:
            return True
        return any(f.rule_id == rid and fnmatch.fnmatchcase(f.location, pat) for rid, pat in self.rules)


def parse_ignore(text: str, source: str = DEFAULT_IGNORE_FILE) -> IgnoreRules:
    ig = IgnoreRules()
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split(" #", 1)[0].strip()    # trailing comment
        first, _, rest = line.partition(" ")
        rest = rest.strip()
        if _FP.match(first) and not rest:
            ig.fingerprints.add(first)
        elif _RULE_ID.match(first.upper()):
            ig.rules.append((first.upper(), rest or "*"))
        else:
            raise BaselineError(f"{source} line {n}: expected a fingerprint, a rule ID like MX-H004, "
                                f"or a rule ID and a location pattern")
    return ig


def load_ignore(path: str) -> IgnoreRules:
    try:
        with open(path, encoding="utf-8") as fh:
            return parse_ignore(fh.read(), path)
    except OSError as e:
        raise BaselineError(f"cannot read ignore file {path}: {e.strerror or e}") from e


def suppress(findings, baseline: dict | None = None, ignore: IgnoreRules | None = None):
    """Split findings into (kept, dropped); dropped holds (finding, "baseline" or "ignore")."""
    kept, dropped = [], []
    for f in findings:
        if baseline and f.fingerprint in baseline:
            dropped.append((f, "baseline"))
        elif ignore and ignore.matches(f):
            dropped.append((f, "ignore"))
        else:
            kept.append(f)
    return kept, dropped
