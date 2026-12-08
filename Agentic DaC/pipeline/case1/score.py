"""Score the Case 1 extractor against the labeled test set.

Run from the pipeline folder:
    python -m case1.score              # summary
    python -m case1.score --errors     # also list every miss and wrong value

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

from .extract import extract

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
    args = ap.parse_args()

    tp = defaultdict(int); fn = defaultdict(int); fp = defaultdict(int)
    by_source = defaultdict(lambda: [0, 0, 0])  # tp, fn, fp
    errors = []
    for label, text in load_testset():
        expected = {(i["type"], i["value"].lower()) for i in label["iocs"] if i["in_focus"]}
        neutral = {i["value"].lower() for i in label["iocs"] if not i["in_focus"] and "looks_like" not in i}
        excluded = {x["value"].lower() for x in label["excluded_lookalikes"]}
        cidrs = [ipaddress.ip_network(i["value"], strict=False) for i in label["iocs"] if i["type"] == "cidr"]
        got = {(r["type"], r["value"]): r for r in extract(text)}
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

    def row(name, t, n, p):
        prec, rec = (t / (t + p) if t + p else 1.0), (t / (t + n) if t + n else 1.0)
        ok = "ok" if prec >= TARGET and rec >= TARGET else "--"
        print(f"{name:22} {t:4} {n:4} {p:4}   {pct(t, t + p)}  {pct(t, t + n)}   {ok}")

    print(f"{'':22} {'hit':>4} {'miss':>4} {'wrong':>5}  precision  recall   (target {TARGET:.0%} both)")
    for typ in FOCUS:
        row(typ, tp[typ], fn[typ], fp[typ])
    row("ALL", sum(tp.values()), sum(fn.values()), sum(fp.values()))
    print()
    for name, (t, n, p) in sorted(by_source.items()):
        row(name, t, n, p)
    if args.errors:
        print()
        for e in sorted(errors, key=lambda e: (e[2], e[1], e[0])):
            print(" | ".join(e))


if __name__ == "__main__":
    main()
