"""Score the Case 2 extractor against the labeled sets in research/case2/labels.

Run from the pipeline folder:
    python -m case2.score                    # main set, summary
    python -m case2.score --errors           # also list every miss and wrong technique
    python -m case2.score --set holdout      # held-out set: score once per method, don't tune on it
    python -m case2.score --report case2/results/main_score.md
    python -m case2.score --model            # add the model step (model.py); needs API credentials
    python -m case2.score --model --dry-run  # size and cost estimate, no API calls

How it counts:
- Technique level (the target): IDs are compared by parent technique, so
  T1059.001 and T1059.003 match each other. A labeled technique is found if any
  returned ID has its parent. A returned ID is wrong unless its parent is labeled
  or acceptable. Target: 90% precision, 80% recall.
- Exact level (sub-technique accuracy, reported separately): full IDs must
  match; acceptable IDs are neutral.
- A returned technique whose quote isn't in the article counts as wrong.
- Revoked IDs are mapped to their v20.1 replacement before comparing.
- Recall is also split by whether the article states the labeled ID itself
  ("stated") or only describes the behavior ("prose").
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from collections import defaultdict
from datetime import date

from .attack import VERSION, parent, resolve
from .extract import extract, quotes_ok, stated_ids

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))           # "Agentic DaC"
LABELS = os.path.join(ROOT, "research", "case2", "labels")
TARGET_P, TARGET_R = 0.90, 0.80


def load(set_name: str):
    for path in sorted(glob.glob(os.path.join(LABELS, "*.json"))):
        label = json.load(open(path, encoding="utf-8"))
        if set_name != "all" and label["set"] != set_name:
            continue
        text_path = os.path.join(ROOT, label["text_from"])
        if not os.path.exists(text_path):
            raise SystemExit(f"missing {text_path}: fetch the phase 1 articles first")
        yield label, open(text_path, encoding="utf-8").read()


def pct(n: int, d: int) -> str:
    return f"{100 * n / d:5.1f}%" if d else "    -"


class Tally:
    def __init__(self):
        self.tp = self.fn = self.fp = 0

    def p(self):
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    def r(self):
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 1.0

    def met(self):
        return "yes" if self.p() >= TARGET_P and self.r() >= TARGET_R else "no"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", default="main", choices=("main", "holdout", "all"))
    ap.add_argument("--errors", action="store_true", help="list misses and wrong techniques")
    ap.add_argument("--report", metavar="PATH", help="also write the results as a Markdown file")
    ap.add_argument("--model", action="store_true", help="add the model step for prose (model.py)")
    ap.add_argument("--dry-run", action="store_true", help="with --model: estimate size and cost, no API calls")
    args = ap.parse_args()

    tech, exact = Tally(), Tally()
    split = {"stated": Tally(), "prose": Tally()}
    by_source: dict[str, Tally] = defaultdict(Tally)
    errors, n_articles, n_empty, bad_quotes = [], 0, 0, 0
    n_rejected, est_cost = 0, 0.0
    method = "stated IDs + model step" if args.model else "stated IDs only"

    for label, text in load(args.set):
        n_articles += 1
        n_empty += not label["behaviors"]
        exp = {resolve(b["technique"]) or b["technique"] for b in label["behaviors"]}
        acc = {resolve(a["technique"]) or a["technique"] for a in label["acceptable"]}
        in_text = {resolve(s) for s, *_ in stated_ids(text)} - {None}

        if args.model:
            from .model import estimate, extract_with_model
            if args.dry_run:
                print(f"{label['id']} {label['title'][:60]}", file=sys.stderr)
                est_cost += estimate(text, n_articles == 1)[1]
            records, rejected = extract_with_model(text, dry_run=args.dry_run, first=n_articles == 1)
            n_rejected += len(rejected)
            errors += [(label["id"], "DROPPED", r["technique"], r["why"]) for r in rejected]
        else:
            records = extract(text)
        got = {}
        for rec in records:
            if quotes_ok(text, rec):
                got[rec["technique"]] = rec
            else:
                bad_quotes += 1
                tech.fp += 1; by_source[label["source"]].fp += 1
                errors.append((label["id"], "WRONG", rec["technique"], "quote not in article"))

        # Technique level
        exp_p, acc_p, got_p = {parent(t) for t in exp}, {parent(t) for t in acc}, {parent(t) for t in got}
        src = by_source[label["source"]]
        for t in sorted(exp_p):
            hit = t in got_p
            kind = "stated" if any(parent(x) == t for x in in_text & exp) else "prose"
            if hit:
                tech.tp += 1; src.tp += 1; split[kind].tp += 1
            else:
                tech.fn += 1; src.fn += 1; split[kind].fn += 1
                errors.append((label["id"], "MISS", t, kind))
        for t in sorted(got_p - exp_p - acc_p):
            tech.fp += 1; src.fp += 1
            ids = ", ".join(sorted(x for x in got if parent(x) == t))
            errors.append((label["id"], "WRONG", ids, got[min(ids.split(", "))]["quotes"][0][:100]))

        # Exact level
        for t in exp:
            if t in got:
                exact.tp += 1
            else:
                exact.fn += 1
        exact.fp += len(set(got) - exp - acc)

    def line(name, t):
        return f"{name:28} {t.tp:4} {t.fn:5} {t.fp:5}   {pct(t.tp, t.tp + t.fp)}  {pct(t.tp, t.tp + t.fn)}"

    if args.model and args.dry_run:
        print(f"dry run: about ${est_cost:.2f} for {n_articles} articles if none are cached "
              f"(rough: ~4 characters per token, ~6,000 output tokens each)\n")
    print(f"Case 2 extractor ({method}), {args.set} set: {n_articles} articles "
          f"({n_empty} with no attacker behavior), ATT&CK {VERSION}")
    print(f"{'':28} {'found':>4} {'miss':>5} {'wrong':>5}  precision  recall")
    print(line("technique level (target)", tech) + f"   target met ({TARGET_P:.0%}/{TARGET_R:.0%}): {tech.met()}")
    print(line("exact ID (sub-technique)", exact))
    print(line("  recall, stated in text", split["stated"]))
    print(line("  recall, prose only", split["prose"]))
    if n_rejected:
        print(f"{n_rejected} model techniques dropped by the checks (unknown ID or quote not in article)")
    if bad_quotes:
        print(f"{bad_quotes} returned techniques had a quote not in the article (counted wrong)")
    print()
    for name, t in sorted(by_source.items()):
        print(line(name, t))
    errors.sort(key=lambda e: (e[1], e[0], e[2]))
    if args.errors:
        print()
        for e in errors:
            print(" | ".join(e))

    if args.report:
        head = "| | Found | Missed | Wrong | Precision | Recall |\n| --- | --- | --- | --- | --- | --- |"

        def mrow(name, t):
            return f"| {name} | {t.tp} | {t.fn} | {t.fp} | {pct(t.tp, t.tp + t.fp).strip()} | {pct(t.tp, t.tp + t.fn).strip()} |"
        lines = [
            f"# Case 2 {args.set} score ({date.today().isoformat()})", "",
            f"Extractor ({method}) on {n_articles} articles "
            f"({n_empty} with no attacker behavior), ATT&CK {VERSION}. Target at technique level: "
            f"{TARGET_P:.0%} precision, {TARGET_R:.0%} recall (target met: {tech.met()}). "
            f"Made by `python -m case2.score --report`.", "",
            "## Overall", "", head,
            mrow("Technique level (target)", tech), mrow("Exact ID (sub-technique)", exact),
            mrow("Recall, stated in text", split["stated"]), mrow("Recall, prose only", split["prose"]), "",
            "## By source (technique level)", "", head,
            *[mrow(name, t) for name, t in sorted(by_source.items())], "",
            "## Misses and wrong techniques", "",
        ]
        if errors:
            lines += ["| Article | Result | Technique | Detail |", "| --- | --- | --- | --- |",
                      *[f"| {a} | {r.lower()} | {t} | {d.replace('|', '/')} |" for a, r, t, d in errors]]
        else:
            lines.append("None.")
        os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
        open(args.report, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        print(f"\nreport written to {args.report}")


if __name__ == "__main__":
    main()
