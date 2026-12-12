"""Score the Case 1 extractor against the labeled test set.

Run from the pipeline folder:
    python -m case1.score              # summary
    python -m case1.score --errors     # also list every miss and wrong value
    python -m case1.score --report case1/results/testset_score.md   # save as Markdown

Expected results are the labels' in-focus IoCs (hashes, IPv4, domains).
A returned value counts as wrong unless it is expected, except that a value
labeled as an out-of-focus IoC (for example a URL's host labeled only as part
of a URL) is neutral. Values labeled with `looks_like` (git commits, Docker
digests, key fingerprints) and `excluded_lookalikes` are always wrong.
"""
from __future__ import annotations

import argparse
import ipaddress
import glob
import json
import os
from collections import defaultdict
from datetime import date

from .extract import extract
from .review import review

HERE = os.path.dirname(os.path.abspath(__file__))
TESTSET = os.path.normpath(os.path.join(HERE, "..", "..", "research", "phase1", "testset"))
FOCUS = ("md5", "sha1", "sha256", "ipv4", "domain")
TARGET = 0.95


def load_testset(testset: str = TESTSET):
    for path in sorted(glob.glob(os.path.join(testset, "labels", "*.json"))):
        label = json.load(open(path, encoding="utf-8"))
        text_path = os.path.join(testset, "articles", "text", f"{label['id']}.txt")
        if not os.path.exists(text_path):
            raise SystemExit(f"missing {text_path}: run testset/tools/fetch.py first")
        yield label, open(text_path, encoding="utf-8").read()


def pct(n: int, d: int) -> str:
    return f"{100 * n / d:5.1f}%" if d else "    -"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--errors", action="store_true", help="list misses and wrong values")
    ap.add_argument("--report", metavar="PATH", help="also write the results as a Markdown file")
    ap.add_argument("--testset", default=TESTSET, help="labeled set folder (default: research/phase1/testset)")
    ap.add_argument("--model", action="store_true", help="rules + model review (review.py); calls the API unless cached")
    ap.add_argument("--dry-run", action="store_true", help="with --model: print prompts, call nothing")
    args = ap.parse_args()
    run = (lambda t: review(t, dry_run=args.dry_run)) if args.model else extract

    tp = defaultdict(int); fn = defaultdict(int); fp = defaultdict(int)
    by_source = defaultdict(lambda: [0, 0, 0])  # tp, fn, fp
    errors = []
    for label, text in load_testset(args.testset):
        expected = {(i["type"], i["value"].lower()) for i in label["iocs"] if i["in_focus"]}
        neutral = {i["value"].lower() for i in label["iocs"] if not i["in_focus"] and "looks_like" not in i}
        excluded = {x["value"].lower() for x in label["excluded_lookalikes"]}
        cidrs = [ipaddress.ip_network(i["value"], strict=False) for i in label["iocs"] if i["type"] == "cidr"]
        got = {(r["type"], r["value"]): r for r in run(text)}
        # A host inside a labeled attacker range is part of that IoC: neutral, unless excluded.
        for typ, value in got:
            if typ == "ipv4" and value not in excluded and any(ipaddress.ip_address(value) in n for n in cidrs):
                neutral.add(value)
        src = by_source[label["source"]]
        for key in expected:
            if key in got:
                tp[key[0]] += 1; src[0] += 1
            else:
                fn[key[0]] += 1; src[1] += 1
                errors.append((label["id"], "MISS", key[0], key[1], ""))
        for key, rec in got.items():
            if key in expected or key[1] in neutral:
                continue
            fp[key[0]] += 1; src[2] += 1
            errors.append((label["id"], "WRONG", key[0], key[1], rec["context"][:110]))

    def met(t, n, p):
        prec, rec = (t / (t + p) if t + p else 1.0), (t / (t + n) if t + n else 1.0)
        return "yes" if prec >= TARGET and rec >= TARGET else "no"

    def row(name, t, n, p):
        print(f"{name:22} {t:4} {n:4} {p:4}   {pct(t, t + p)}  {pct(t, t + n)}   {met(t, n, p)}")

    all_ = (sum(tp.values()), sum(fn.values()), sum(fp.values()))
    print(f"{'':22} {'hit':>4} {'miss':>4} {'wrong':>5}  precision  recall   target met ({TARGET:.0%} both)")
    for typ in FOCUS:
        row(typ, tp[typ], fn[typ], fp[typ])
    row("ALL", *all_)
    print()
    for name, (t, n, p) in sorted(by_source.items()):
        row(name, t, n, p)
    errors.sort(key=lambda e: (e[2], e[1], e[0]))
    if args.errors:
        print()
        for e in errors:
            print(" | ".join(e))

    if args.report:
        def mrow(name, t, n, p):
            return f"| {name} | {t} | {n} | {p} | {pct(t, t + p).strip()} | {pct(t, t + n).strip()} | {met(t, n, p)} |"
        head = "| | Found | Missed | Wrong | Precision | Recall | Target met |\n| --- | --- | --- | --- | --- | --- | --- |"
        lines = [
            f"# Case 1 test-set score ({date.today().isoformat()})", "",
            f"{'Rules + model review (`case1/review.py`)' if args.model else 'Extractor `case1/extract.py`'} on the labeled set in `{os.path.relpath(args.testset, os.path.join(HERE, '..', '..'))}` "
            f"({len({e for e in by_source})} sources, {sum(sum(v[:2]) for v in by_source.values())} expected IoCs). "
            f"Target: {TARGET:.0%} precision and {TARGET:.0%} recall. Made by `python -m case1.score --report`.", "",
            *(["**Caveat:** the rules were tuned on this same test set, so these numbers are optimistic.", ""]
              if os.path.abspath(args.testset) == os.path.abspath(TESTSET) else []),
            "## By indicator type", "", head,
            *[mrow(t, tp[t], fn[t], fp[t]) for t in FOCUS], mrow("**All**", *all_), "",
            "## By source", "", head,
            *[mrow(name, *v) for name, v in sorted(by_source.items())], "",
            "## Misses and wrong values", "",
        ]
        if errors:
            lines += ["| Article | Result | Type | Value | Context |", "| --- | --- | --- | --- | --- |",
                      *[f"| {a} | {r.lower()} | {t} | `{v}` | {c.replace('|', '/')} |" for a, r, t, v, c in errors]]
        else:
            lines.append("None.")
        os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
        open(args.report, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        print(f"\nreport written to {args.report}")


if __name__ == "__main__":
    main()
