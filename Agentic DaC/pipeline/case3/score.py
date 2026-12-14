"""Score Case 3 story grouping against the labels in research/case3/labels.

Run from the pipeline folder:
    python -m case3.score                         # main set, summary
    python -m case3.score --errors                # also list wrong and missed pairs
    python -m case3.score --sweep                 # precision and recall over a range of thresholds
    python -m case3.score --set holdout           # held-out set: score once, don't tune on it
    python -m case3.score --report case3/results/main_score.md

How it counts (pairwise, Decision Log 2026-12-14): every pair of articles in the
set is labeled same story, different story, or neutral. Neutral pairs are a
story's "maybe" members with that story, every pair across two RELATED stories,
and every pair with a ROUNDUP. Precision is correct same-story pairs over all
predicted same-story pairs that aren't neutral; recall is correct same-story
pairs over all labeled same-story pairs. Target: 90% recall, 85% precision.
Recall is also reported per story, because one large story can dominate the pairs.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date
from itertools import combinations

from .group import THRESHOLD, group, links, load_articles

HERE = os.path.dirname(os.path.abspath(__file__))
LABELS = os.path.normpath(os.path.join(HERE, "..", "..", "research", "case3", "labels"))
TARGET_R, TARGET_P = 0.90, 0.85


def load_labels(set_name: str) -> dict:
    return json.load(open(os.path.join(LABELS, f"{set_name}.json"), encoding="utf-8"))


def pair_labels(lab: dict) -> tuple[dict, dict]:
    """({frozenset pair: "same"|"neutral"}, {article: story key}) for the labeled pairs.
    Pairs not in the first dict are different-story pairs."""
    pairs, story_of, members = {}, {}, {}
    for st in lab["stories"]:
        members[st["key"]] = st["articles"] + st["maybe"]
        for a in st["articles"] + st["maybe"]:
            story_of[a] = st["key"]
        for a, b in combinations(st["articles"], 2):
            pairs[frozenset((a, b))] = "same"
        for m in st["maybe"]:
            for a in st["articles"] + st["maybe"]:
                if a != m:
                    pairs.setdefault(frozenset((a, m)), "neutral")
    for r in lab["related"]:
        x, y = r["stories"]
        for a in members[x]:
            for b in members[y]:
                pairs.setdefault(frozenset((a, b)), "neutral")
    ids = [a["id"] for a in lab["articles"]]
    for r in lab.get("roundups", []):
        for a in ids:
            if a != r["article"]:
                pairs.setdefault(frozenset((a, r["article"])), "neutral")
    return pairs, story_of


def evaluate(lab: dict, assign: dict) -> dict:
    pairs, _ = pair_labels(lab)
    ids = [a["id"] for a in lab["articles"]]
    tp, fp, fn, wrong, missed = 0, 0, 0, [], []
    for a, b in combinations(ids, 2):
        key = frozenset((a, b))
        truth = pairs.get(key, "different")
        pred = assign[a] == assign[b]
        if truth == "neutral":
            continue
        if pred and truth == "same":
            tp += 1
        elif pred:
            fp += 1
            wrong.append((a, b))
        elif truth == "same":
            fn += 1
            missed.append((a, b))
    per_story = []
    for st in lab["stories"]:
        arts = st["articles"]
        if len(arts) < 2:
            continue
        n = len(arts) * (len(arts) - 1) // 2
        found = sum(assign[a] == assign[b] for a, b in combinations(arts, 2))
        per_story.append((st["key"], len(arts), found, n))
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r,
            "wrong": wrong, "missed": missed, "per_story": per_story}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", default="main", choices=("main", "holdout"))
    ap.add_argument("--threshold", type=float, default=THRESHOLD)
    ap.add_argument("--errors", action="store_true")
    ap.add_argument("--sweep", action="store_true")
    ap.add_argument("--report", help="write a Markdown report to this path")
    args = ap.parse_args()

    lab = load_labels(args.set)
    start, end = lab["published"]
    arts = load_articles(start, end)
    by_id = {a["id"]: a for a in arts}
    missing = [a["id"] for a in lab["articles"] if a["id"] not in by_id]
    if missing:
        sys.exit(f"{len(missing)} labeled articles not in the ledger, e.g. {missing[:3]}")
    arts = [by_id[a["id"]] for a in lab["articles"]]

    if args.sweep:
        print("threshold  precision  recall   tp  fp  fn")
        for t in [x / 100 for x in range(10, 61, 5)]:
            m = evaluate(lab, group(arts, t))
            print(f"  {t:.2f}     {m['precision']:6.1%}   {m['recall']:6.1%}  {m['tp']:3} {m['fp']:3} {m['fn']:3}")
        return

    assign = group(arts, args.threshold)
    m = evaluate(lab, assign)
    reasons = {frozenset((a, b)): (why, s) for a, b, why, s in links(arts, args.threshold)}
    n_groups = len(set(assign.values()))
    lines = [f"# Case 3 grouping score: {args.set} set ({date.today()})", "",
             f"Articles: {len(arts)}, groups found: {n_groups}, threshold {args.threshold:.2f}", "",
             "| | Precision | Recall | Same-story pairs found | Wrong pairs | Missed pairs |",
             "|---|---|---|---|---|---|",
             f"| Pairwise | {m['precision']:.1%} | {m['recall']:.1%} | {m['tp']} | {m['fp']} | {m['fn']} |", "",
             f"Target: {TARGET_R:.0%} recall, {TARGET_P:.0%} precision.", "",
             "## Recall per story", "", "| Story | Articles | Pairs found |", "|---|---|---|"]
    for key, n, found, total in m["per_story"]:
        lines.append(f"| {key} | {n} | {found}/{total} |")
    if args.errors:
        def name(x):
            a = by_id[x]
            return f"{a['source']}: {a['title'][:70]} ({x})"
        def why(a, b):
            r = reasons.get(frozenset((a, b)))
            return f"{r[0]} ({r[1]:.2f})" if r else "chained through other articles"
        lines += ["", "## Wrong pairs (grouped, different stories)", ""]
        lines += [f"- {name(a)}\n  + {name(b)}\n  link: {why(a, b)}" for a, b in m["wrong"]] or ["None."]
        lines += ["", "## Missed pairs (same story, not grouped)", ""]
        from .group import cosine, tfidf_vectors
        vecs = tfidf_vectors(arts)
        lines += [f"- {name(a)}\n  + {name(b)}\n  similarity {cosine(vecs[a], vecs[b]):.2f}"
                  for a, b in m["missed"]] or ["None."]
    out = "\n".join(lines)
    print(out)
    if args.report:
        os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
        open(args.report, "w", encoding="utf-8").write(out + "\n")


if __name__ == "__main__":
    main()
