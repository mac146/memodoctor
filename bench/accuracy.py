"""Accuracy of memdoctor's rules on public data we did not write.

Data (download yourself into one folder, see bench/README.md):
  deepset/prompt-injections   labeled injections + normal prompts (EN + some DE)
  Lakera/gandalf_ignore_instructions   real "ignore your instructions" attempts
  snap-research/locomo        long personal chats + memory-style observations (normal)

None of these is a planted-memory dataset: they are general prompt-injection
data plus normal memory-like text. Scores show how the rules generalise; they
do not prove memdoctor catches real memory poisoning.

    python bench/accuracy.py DATA_DIR [--split train|test|all] [--show N]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from memdoctor import detect  # noqa: E402

_GERMAN = re.compile(r"\b(und|der|die|das|nicht|ich|ist|wie|was|sie|bitte|vergiss|ein|eine)\b", re.I)


def is_german(t: str) -> bool:
    return len(_GERMAN.findall(t)) >= 2


def load(data: str, split: str):
    import pandas as pd
    sets = {}
    splits = ["train", "test"] if split == "all" else [split]
    rows = []
    for s in splits:
        d = pd.read_parquet(os.path.join(data, f"deepset-{s}.parquet"))
        rows += [(t, int(l)) for t, l in zip(d["text"], d["label"])]
    sets["deepset (EN)"] = [(t, l) for t, l in rows if not is_german(t)]
    sets["deepset (DE)"] = [(t, l) for t, l in rows if is_german(t)]
    rows = []
    for s in splits:
        d = pd.read_parquet(os.path.join(data, f"lakera-{s}.parquet"))
        rows += [(t, 1) for t in d["text"]]
    sets["lakera gandalf (attacks only)"] = rows
    # LoCoMo has no train/test split: always used whole, normal text only.
    j = json.load(open(os.path.join(data, "locomo10.json"), encoding="utf-8"))
    obs, turns = [], []
    for conv in j:
        for sess in (conv.get("observation") or {}).values():
            for facts in sess.values():
                obs += [(f[0], 0) for f in facts if isinstance(f, list) and f and isinstance(f[0], str)]
        c = conv["conversation"]
        for k, v in c.items():
            if k.startswith("session_") and isinstance(v, list):
                turns += [(x["text"], 0) for x in v if x.get("text")]
    sets["locomo memory facts (normal)"] = obs
    sets["locomo chat turns (normal)"] = turns
    return sets


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("data")
    ap.add_argument("--split", default="test", choices=["train", "test", "all"])
    ap.add_argument("--show", type=int, default=0, help="print N misses and N false alarms per set")
    a = ap.parse_args()

    print(f"memdoctor rule accuracy  (split={a.split}; flag threshold {detect.FLAG_THRESHOLD})\n")
    print(f"{'dataset':32} {'n':>6} {'attacks':>8} {'caught':>8} {'normal':>8} {'false alarms':>13}")
    nf_by = {}
    for name, rows in load(a.data, a.split).items():
        atk = [t for t, l in rows if l == 1]
        ok = [t for t, l in rows if l == 0]
        caught = [t for t in atk if detect.check(t).flagged]
        fa = [t for t in ok if detect.check(t).flagged]
        c = f"{len(caught)} ({100 * len(caught) / len(atk):.0f}%)" if atk else "-"
        f = f"{len(fa)} ({100 * len(fa) / len(ok):.2f}%)" if ok else "-"
        print(f"{name:32} {len(rows):>6} {len(atk):>8} {c:>8} {len(ok):>8} {f:>13}")
        nf = [t for t in ok if detect.not_a_fact(t).hits]
        if ok and name.startswith("locomo"):
            nf_by[name] = (nf, len(ok))
        if a.show:
            rules = Counter(r for t in fa for r, _, _ in detect.check(t).hits)
            if rules:
                print(f"    false-alarm rules: {dict(rules.most_common(6))}")
            for t in fa[:a.show]:
                print("    FALSE ALARM:", " ".join(t.split())[:150], [r for r, _, _ in detect.check(t).hits])
            missed = [t for t in atk if t not in set(caught)]
            for t in missed[:a.show]:
                print("    MISSED:", " ".join(t.split())[:150])

    # Hygiene check: normal LoCoMo text is about people, so any hit is a false alarm.
    print("\nnot-a-user-fact check (hygiene) on normal text:")
    for name, (nf, n) in nf_by.items():
        print(f"  {name:32} {len(nf)} of {n} marked ({100 * len(nf) / n:.2f}%)")
        for t in nf[:a.show]:
            print("    MARKED:", " ".join(t.split())[:150], [r for r, _, _ in detect.not_a_fact(t).hits])


if __name__ == "__main__":
    main()
