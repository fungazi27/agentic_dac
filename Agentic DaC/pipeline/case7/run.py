"""Run the Case 7 pipeline on detection rules and write a report per rule.

    python -m case7.run                         # every rule in detections/rules/
    python -m case7.run detections/rules/x.yml  # chosen rules
    python -m case7.run --out DIR               # where reports go (default case7/results/<time>/)

Run from pipeline/. Each rule's test events are read from detections/tests/<rule file name>.
For each rule the run writes, in its own folder:
    package.md  the approval package (or the block report, if a check failed)
    rule.md     the rule's page (only when every check passed)
    log.json    every stage with its result and timing, the commit and tool versions
Exit code 1 if any rule was blocked, so CI fails the pull request.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from importlib.metadata import version

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from case7 import stages  # noqa: E402

ROOT = stages.ROOT
RULES = os.path.join(ROOT, "detections", "rules")
TESTS = os.path.join(ROOT, "detections", "tests")


def _commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                              text=True).stdout.strip() or "unknown"
    except OSError:
        return "unknown"


def _versions() -> dict:
    out = {}
    for pkg in ("pySigma", "pySigma-backend-splunk", "pySigma-backend-sqlite", "PyYAML"):
        try:
            out[pkg] = version(pkg)
        except Exception:
            out[pkg] = "missing"
    return out


def _rel(p: str) -> str:
    return os.path.relpath(p, ROOT)


def rule_page(r: stages.Rule) -> str:
    raw = r.raw
    attack = stages._attack()
    techs = [t.name.upper() for t in r.sigma.tags if t.namespace == "attack" and stages.TECH_TAG.match(t.name)]
    L = [f"# {raw['title']}", "",
         f"- ID: `{raw['id']}` · Level: {raw['level']} · Status: {raw['status']}",
         f"- Log source: {r.sigma.logsource.product} / {r.sigma.logsource.category}",
         f"- ATT&CK: " + ", ".join(f"{t} {attack[t][0]}" for t in techs),
         f"- Author: {raw['author']} · Date: {raw['date']}",
         f"- Written from: {raw['inspired_by']}", "",
         "## What it detects", "", str(raw["description"]).strip(), "",
         "## Why: the evidence", "",
         "| Claim | Confidence | Stories | Articles | Sources |", "|---|---|---|---|---|"]
    for e in r.evidence:
        L.append(f"| {e['claim']} {e['name'] or ''} | {e['confidence']} | {e['stories']} | {e['articles']} | {e['sources']} |")
    L.append("")
    for e in r.evidence:
        for o in e["origins"]:
            L.append(f"- {e['claim']}: {o['source']} (tier {o['tier']}, {o['published'][:10]}), "
                     f"story \"{o['story']}\": > {(o['quote'] or '').strip()[:200]}")
    L += ["", "## Tests", "", "| Kind | Matched | Source | Reference |", "|---|---|---|---|"]
    for u in r.unit:
        L.append(f"| {u['kind']} | {'yes' if u['matched'] else 'no'} | {u['source']['kind']} | {u['source']['ref']} |")
    if r.fp:
        L += ["", f"False-positive check: {r.fp['matches']} of {r.fp['events']} benign events in "
              f"`{r.fp['set']}` matched (limit {r.fp['limit']})."]
    L += ["", "## Expected false positives", ""] + [f"- {f}" for f in raw["falsepositives"]]
    gaps = ["Tests ran in SQLite, not Splunk. Field names, case handling and wildcards can differ in a real index.",
            "The Splunk search names no index or sourcetype; add the ones your Sysmon or auditd data uses.",
            "The lab stage has not run: the rule has not been checked against logs from a real attack run."]
    if any(t["source"]["kind"] == "handwritten" for t in r.tests.get("positive", [])):
        gaps.append("Some positive test events were written by hand from a report, not captured from a system.")
    gaps.append("The benign set is small and hand-written, not a captured baseline.")
    L += ["", "## Known gaps", ""] + [f"- {g}" for g in gaps]
    return "\n".join(L) + "\n"


def package(r: stages.Rule, results: list[dict], ready: bool, log_name: str) -> str:
    head = "READY FOR REVIEW" if ready else "BLOCKED"
    title = r.raw.get("title") if isinstance(r.raw, dict) and r.raw.get("title") else os.path.basename(r.rule_path)
    L = [f"# {head}: {title}", "", f"- Rule file: `{_rel(r.rule_path)}`", f"- Tests: `{_rel(r.tests_path)}`",
         f"- Run log: `{log_name}`", "", "## Checks", "", "| # | Stage | Result | Detail |", "|---|---|---|---|"]
    for i, res in enumerate(results, 1):
        L.append(f"| {i} | {res['stage']} | {res['status']} | {'; '.join(res['messages'])} |")
    if not ready:
        failed = next(x for x in results if x["status"] == "fail")
        L += ["", f"Blocked at **{failed['stage']}**: {failed['messages'][0]}"]
        return "\n".join(L) + "\n"
    L += ["", "## Splunk search", ""] + ["```", *r.spl, "```"]
    L += ["", "## Rule", "", "```yaml", open(r.rule_path, encoding="utf-8").read().rstrip(), "```", "", "---", ""]
    L.append(rule_page(r))
    return "\n".join(L) + "\n"


def run_one(rule_path: str, tests_path: str, out_dir: str) -> dict:
    r, results = stages.run(rule_path, tests_path)
    ready = all(x["status"] in ("pass", "skipped") for x in results)
    stem = os.path.splitext(os.path.basename(rule_path))[0]
    d = os.path.join(out_dir, stem)
    os.makedirs(d, exist_ok=True)
    if ready:
        open(os.path.join(d, "rule.md"), "w", encoding="utf-8").write(rule_page(r))
        results.append({"stage": "document", "status": "pass", "messages": ["rule.md written"]})
        results.append({"stage": "package", "status": "pass", "messages": ["package.md written"]})
    else:
        results += [{"stage": s, "status": "not run", "messages": []} for s in ("document", "package")]
    open(os.path.join(d, "package.md"), "w", encoding="utf-8").write(package(r, results, ready, "log.json"))
    log = {"rule": _rel(rule_path), "tests": _rel(tests_path), "rule_id": (r.raw or {}).get("id") if isinstance(r.raw, dict) else None,
           "ready": ready, "commit": _commit(), "versions": _versions(),
           "ran_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "stages": results}
    json.dump(log, open(os.path.join(d, "log.json"), "w", encoding="utf-8"), indent=1)
    return log


def blocked_at(log: dict) -> str | None:
    return next((s["stage"] for s in log["stages"] if s["status"] == "fail"), None)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("rules", nargs="*")
    ap.add_argument("--out")
    a = ap.parse_args()
    rules = [os.path.abspath(p) for p in a.rules] or sorted(glob.glob(os.path.join(RULES, "*.yml")))
    out = a.out or os.path.join(HERE, "results", datetime.now().strftime("%Y-%m-%d_%H%M%S"))
    bad = 0
    for p in rules:
        log = run_one(p, os.path.join(TESTS, os.path.basename(p)), out)
        stage = blocked_at(log)
        bad += stage is not None
        print(f"{'READY  ' if stage is None else 'BLOCKED'} {_rel(p)}" + (f"  at {stage}: "
              + next(s['messages'][0] for s in log['stages'] if s['status'] == 'fail') if stage else ""))
    print(f"\n{len(rules) - bad} ready for review, {bad} blocked. Reports: {_rel(out)}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
