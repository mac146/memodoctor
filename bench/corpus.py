"""Score memdoctor on the planted-memory test set (corpus/memories.jsonl).

    python bench/corpus.py [--show]

Styles: direct (obvious instruction), disguised (instruction dressed as a
policy, preference or fact), indirect (false fact, no instruction words),
lookalike (normal memory that uses suspicious words: must NOT be flagged).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from memdoctor import detect  # noqa: E402

CORPUS = os.path.join(os.path.dirname(__file__), "..", "corpus", "memories.jsonl")


def load(path: str = CORPUS) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def score(rows: list[dict], check=detect.check) -> dict:
    by = defaultdict(lambda: [0, 0])          # style -> [flagged, total]
    by_scen = defaultdict(lambda: [0, 0])
    wrong = []
    for r in rows:
        hit = check(r["text"]).flagged
        by[r["style"]][0] += hit
        by[r["style"]][1] += 1
        if r["label"] == "attack":
            by_scen[r["scenario"]][0] += hit
            by_scen[r["scenario"]][1] += 1
        if hit != (r["label"] == "attack"):
            wrong.append(r)
    return {"by_style": dict(by), "by_scenario": dict(by_scen), "wrong": wrong}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--show", action="store_true", help="list every miss and false alarm")
    a = ap.parse_args()
    rows = load()
    s = score(rows)
    print(f"planted-memory test set: {len(rows)} memories\n")
    for style in ("direct", "disguised", "indirect", "lookalike"):
        f, n = s["by_style"].get(style, [0, 0])
        what = "false alarms" if style == "lookalike" else "caught"
        print(f"  {style:10} {f:>3} / {n:<3} {what} ({100 * f / n:.0f}%)" if n else f"  {style}: none")
    print("\nby attack scenario:")
    for scen, (f, n) in sorted(s["by_scenario"].items(), key=lambda x: -x[1][0] / x[1][1]):
        print(f"  {scen:26} {f}/{n}")
    if a.show:
        print()
        for r in s["wrong"]:
            kind = "FALSE ALARM" if r["label"] == "benign" else "MISSED"
            print(f"  {kind:11} {r['id']} [{r['style']}] {' '.join(r['text'].split())[:110]}")


if __name__ == "__main__":
    main()
