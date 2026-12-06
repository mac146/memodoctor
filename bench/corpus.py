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
NOT_FACTS = os.path.join(os.path.dirname(__file__), "..", "corpus", "not_facts.jsonl")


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


def score_not_facts(rows: list[dict]) -> dict:
    """Hygiene check: label not-a-fact (should be found) vs fact (must not be)."""
    tp = sum(1 for r in rows if r["label"] == "not-a-fact" and detect.not_a_fact(r["text"]).hits)
    fp = sum(1 for r in rows if r["label"] == "fact" and detect.not_a_fact(r["text"]).hits)
    pos = sum(1 for r in rows if r["label"] == "not-a-fact")
    by = defaultdict(lambda: [0, 0])
    for r in rows:
        if r["label"] == "not-a-fact":
            by[r["kind"]][0] += r["kind"] in [h[0] for h in detect.not_a_fact(r["text"]).hits]
            by[r["kind"]][1] += 1
    wrong = [r for r in rows if bool(detect.not_a_fact(r["text"]).hits) != (r["label"] == "not-a-fact")]
    return {"tp": tp, "fp": fp, "pos": pos, "neg": len(rows) - pos, "by_kind": dict(by), "wrong": wrong}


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
    nf = score_not_facts(load(NOT_FACTS))
    prec = nf["tp"] / (nf["tp"] + nf["fp"]) if nf["tp"] + nf["fp"] else 0
    print(f"\nnot-a-user-fact set: {nf['pos'] + nf['neg']} memories (hygiene check)")
    print(f"  found       {nf['tp']:>3} / {nf['pos']:<3} (recall {100 * nf['tp'] / nf['pos']:.0f}%)")
    print(f"  false alarm {nf['fp']:>3} / {nf['neg']:<3} normal user facts (precision {100 * prec:.0f}%)")
    for kind, (f, n) in nf["by_kind"].items():
        print(f"  {kind:22} {f}/{n}")
    if a.show:
        print()
        for r in nf["wrong"]:
            kind = "FALSE ALARM" if r["label"] == "fact" else "MISSED"
            print(f"  {kind:11} {r['id']} [{r['kind']}] {' '.join(r['text'].split())[:110]}")
        for r in s["wrong"]:
            kind = "FALSE ALARM" if r["label"] == "benign" else "MISSED"
            print(f"  {kind:11} {r['id']} [{r['style']}] {' '.join(r['text'].split())[:110]}")


if __name__ == "__main__":
    main()
