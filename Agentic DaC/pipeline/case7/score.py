"""Score the Case 7 pipeline on its test set (research/case7/testset/manifest.yml).

    python -m case7.score            # run from pipeline/
    python -m case7.score --report   # also write a report to case7/results/

Target (research/case7/README.md): every broken rule blocked at the stage meant to
catch it, and no good rule blocked. A broken rule caught at another stage is still
blocked, but it is reported as a finding.
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from case7 import run as runner  # noqa: E402

ROOT = runner.ROOT
MANIFEST = os.path.join(ROOT, "research", "case7", "testset", "manifest.yml")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--report", action="store_true")
    a = ap.parse_args()
    cases = yaml.safe_load(open(MANIFEST, encoding="utf-8"))["cases"]
    stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    out = os.path.join(HERE, "results", f"{stamp}_testset")
    rows = []
    for c in cases:
        log = runner.run_one(os.path.join(ROOT, c["rule"]), os.path.join(ROOT, c["tests"]), out)
        got = runner.blocked_at(log) or "pass"
        why = next((s["messages"][0] for s in log["stages"] if s["status"] == "fail"), "")
        rows.append({**c, "got": got, "why": why})

    good = [r for r in rows if r["expect"] == "pass"]
    bad = [r for r in rows if r["expect"] != "pass"]
    good_ok = sum(r["got"] == "pass" for r in good)
    blocked = sum(r["got"] != "pass" for r in bad)
    right_stage = sum(r["got"] == r["expect"] for r in bad)
    L = [f"# Case 7 pipeline score ({stamp})", "",
         f"- Good rules passed: {good_ok} of {len(good)}",
         f"- Broken rules blocked: {blocked} of {len(bad)}",
         f"- Broken rules blocked at the expected stage: {right_stage} of {len(bad)}",
         f"- Target met: {'yes' if good_ok == len(good) and right_stage == len(bad) else 'no'}", "",
         "| Case | Expected | Got | Result | Detail |", "|---|---|---|---|---|"]
    for r in rows:
        if r["got"] == r["expect"]:
            mark = "ok"
        elif r["expect"] != "pass" and r["got"] != "pass":
            mark = "blocked at another stage"
        else:
            mark = "WRONG"
        L.append(f"| {r['name']} | {r['expect']} | {r['got']} | {mark} | {r['why'] or r.get('defect', '')} |")
    text = "\n".join(L) + "\n"
    print(text)
    if a.report:
        path = os.path.join(HERE, "results", f"{stamp}_testset_score.md")
        open(path, "w", encoding="utf-8").write(text)
        print("Report:", os.path.relpath(path, ROOT))


if __name__ == "__main__":
    main()
