"""Case 7 stages: take one Sigma rule and its test events through every check.

Stages run in order and the first failure stops the run (research/case7/README.md):

    1 lint      valid YAML and Sigma, pySigma's validators, required fields
    2 metadata  ATT&CK tags valid and active in the pinned copy; fields known for the
                log source; evidence claims in the Case 3 store at medium confidence or
                better; test events complete, with one positive not from the inspiring article
    3 convert   converts to Splunk SPL without errors
    4 unit      every positive event matches and no negative does (in-memory SQLite)
    5 fp        matches on the benign set stay within the limit for the rule's level
    6 lab       not built yet: always reported as not run
    7 document  the rule's page
    8 package   the approval package

A rule file is Sigma plus two project fields:
    evidence:    claims in the Case 3 store, as "technique:T1505.003" or "sha256:<hash>"
    inspired_by: URL of the article the rule was written from
Its test file (YAML) has `positive` and `negative` lists. Each item has an `event`
(field: value) and a `source` with `kind` (dataset, lab, handwritten or article) and `ref`.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import time
import warnings
from dataclasses import dataclass, field

import yaml

warnings.filterwarnings("ignore")
from sigma.backends.splunk import SplunkBackend  # noqa: E402
from sigma.backends.sqlite import sqliteBackend  # noqa: E402
from sigma.exceptions import SigmaError  # noqa: E402
from sigma.pipelines.splunk import splunk_windows_pipeline  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402
from sigma.validators.core import validators as SIGMA_VALIDATORS  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PIPELINE = os.path.dirname(HERE)
ROOT = os.path.dirname(PIPELINE)  # "Agentic DaC"
sys.path.insert(0, PIPELINE)
from case3 import store  # noqa: E402

ATTACK_TSV = os.path.join(ROOT, "research", "case2", "attack", "techniques.tsv")
EVIDENCE_DB = store.DEFAULT_DB
BENIGN_DIR = os.path.join(ROOT, "detections", "benign")
FIELDS_FILE = os.path.join(HERE, "fields.yml")

REQUIRED = ["title", "id", "status", "description", "references", "author", "date", "tags",
            "logsource", "detection", "falsepositives", "level", "evidence", "inspired_by"]
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
LEVELS = {"informational", "low", "medium", "high", "critical"}
FP_LIMIT = {"critical": 0, "high": 0, "medium": 1, "low": 3, "informational": 3}
MIN_EVIDENCE = "medium"
SOURCE_KINDS = {"dataset", "lab", "handwritten", "article"}
TECH_TAG = re.compile(r"^t\d{4}(\.\d{3})?$")
STAGES = ["lint", "metadata", "convert", "unit", "fp", "lab", "document", "package"]


@dataclass
class Rule:
    """Everything the stages learn about one rule as they run."""
    rule_path: str
    tests_path: str
    raw: dict = field(default_factory=dict)
    sigma: SigmaRule | None = None
    tests: dict = field(default_factory=dict)
    fields: set = field(default_factory=set)
    spl: list = field(default_factory=list)
    sql: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    unit: list = field(default_factory=list)
    fp: dict = field(default_factory=dict)


class Fail(Exception):
    """A check failed; the message says which and why."""


# ---------- helpers ----------

def _attack():
    out = {}
    for line in open(ATTACK_TSV, encoding="utf-8").read().splitlines()[1:]:
        tid, name, tactics, status = line.split("\t")
        out[tid] = (name, tactics, status)
    return out


def _tactics(attack):
    names = set()
    for _, tactics, _ in attack.values():
        for t in tactics.split(","):
            if t:
                names.add(t.strip())
    return names


def _detection_items(det):
    for x in det.detection_items:
        if hasattr(x, "detection_items"):
            yield from _detection_items(x)
        else:
            yield x


def _logsource_key(rule: SigmaRule) -> str:
    return f"{rule.logsource.product}/{rule.logsource.category}"


def _norm_url(u: str) -> str:
    u = (u or "").strip().lower()
    u = re.sub(r"^https?://(www\.)?", "", u)
    return u.rstrip("/")


def _run_sql(sql_queries: list[str], events: list[dict], fields: set) -> set[int]:
    """Indexes of the events that any of the queries match."""
    cols = sorted({k for e in events for k in e} | set(fields))
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE logs (row_id INTEGER, " + ", ".join(f'"{c}"' for c in cols) + ")")
    for i, e in enumerate(events):
        db.execute(f"INSERT INTO logs VALUES (?, {', '.join('?' for _ in cols)})",
                   [i] + [e.get(c) for c in cols])
    hits = set()
    for q in sql_queries:
        cur = db.execute(q)
        idx = [d[0] for d in cur.description].index("row_id")
        hits |= {row[idx] for row in cur.fetchall()}
    db.close()
    return hits


# ---------- stages ----------

def lint(r: Rule) -> list[str]:
    try:
        r.raw = yaml.safe_load(open(r.rule_path, encoding="utf-8"))
    except yaml.YAMLError as e:
        raise Fail(f"invalid YAML: {str(e).splitlines()[0]}")
    if not isinstance(r.raw, dict):
        raise Fail("the file is not a YAML mapping")
    missing = [k for k in REQUIRED if not r.raw.get(k)]
    if missing:
        raise Fail("missing required fields: " + ", ".join(missing))
    try:
        r.sigma = SigmaRule.from_dict(r.raw)
    except SigmaError as e:
        raise Fail(f"invalid Sigma: {e}")
    if r.raw["status"] not in STATUSES:
        raise Fail(f"status {r.raw['status']!r} is not one of {sorted(STATUSES)}")
    if r.raw["level"] not in LEVELS:
        raise Fail(f"level {r.raw['level']!r} is not one of {sorted(LEVELS)}")
    if not any(t.namespace == "attack" and TECH_TAG.match(t.name) for t in r.sigma.tags):
        raise Fail("no ATT&CK technique tag (attack.tNNNN)")
    issues = []
    for name, v in SIGMA_VALIDATORS.items():
        for issue in v().validate(r.sigma):
            issues.append(f"{name}: {issue.description}")
    if issues:
        raise Fail("Sigma validator issues: " + "; ".join(issues))
    return ["valid Sigma, required fields present, pySigma validators clean"]


def metadata(r: Rule) -> list[str]:
    notes = []
    # ATT&CK tags
    attack = _attack()
    tactics = _tactics(attack)
    tech_tags = []
    for t in r.sigma.tags:
        if t.namespace != "attack":
            continue
        if TECH_TAG.match(t.name):
            tid = t.name.upper()
            if tid not in attack:
                raise Fail(f"ATT&CK tag {tid} is not in the pinned ATT&CK copy")
            if attack[tid][2] != "active":
                raise Fail(f"ATT&CK tag {tid} is {attack[tid][2]} in the pinned ATT&CK copy")
            tech_tags.append(tid)
        elif re.match(r"^[gs]\d{4}$", t.name):
            continue
        elif t.name not in tactics:
            raise Fail(f"ATT&CK tactic tag attack.{t.name} is not a known tactic")
    notes.append("ATT&CK tags valid and active: " + ", ".join(tech_tags))

    # fields
    known = yaml.safe_load(open(FIELDS_FILE, encoding="utf-8"))
    key = _logsource_key(r.sigma)
    if key not in known:
        raise Fail(f"log source {key} has no field list in pipeline/case7/fields.yml")
    for det in r.sigma.detection.detections.values():
        for item in _detection_items(det):
            if item.field is None:
                raise Fail("keyword searches (values with no field) are not allowed")
            r.fields.add(item.field)
    unknown = sorted(f for f in r.fields if f not in known[key])
    if unknown:
        raise Fail(f"fields not in the {key} field list: " + ", ".join(unknown))
    notes.append(f"fields known for {key}: " + ", ".join(sorted(r.fields)))

    # evidence
    if not os.path.exists(EVIDENCE_DB):
        raise Fail("the Case 3 evidence store is missing; run pipeline/case3/store.py build")
    db = sqlite3.connect(f"file:{EVIDENCE_DB}?mode=ro", uri=True)
    ev_techniques = set()
    for claim in r.raw["evidence"]:
        text = str(claim)
        if text.lower().startswith("technique:"):  # the store keeps technique IDs in upper case
            text = text.split(":", 1)[1].upper()
        ids = store.find_claim(db, text)
        if not ids:
            raise Fail(f"evidence claim {claim} is not in the Case 3 store")
        s = store.claim_summary(db, ids[0])
        if store.LEVELS[s["confidence"]] < store.LEVELS[MIN_EVIDENCE]:
            raise Fail(f"evidence claim {claim} is {s['confidence']} confidence; {MIN_EVIDENCE} or better is needed")
        r.evidence.append({"claim": claim, **{k: s[k] for k in ("type", "value", "name", "confidence", "stories", "articles", "sources")},
                           "origins": [{"source": e["source"], "tier": e["tier"], "published": e["published"],
                                        "story": e["story_title"], "quote": e["quote"]}
                                       for e in s["evidence"] if e["role"] == "origin"]})
        if s["type"] == "technique":
            ev_techniques.add(s["value"].upper())
    db.close()
    if ev_techniques and not any(t in ev_techniques or t.split(".")[0] in {e.split(".")[0] for e in ev_techniques}
                                 for t in tech_tags):
        raise Fail("no ATT&CK tag matches a technique in the evidence: " + ", ".join(sorted(ev_techniques)))
    notes.append(f"{len(r.evidence)} evidence claims, all {MIN_EVIDENCE} confidence or better")

    # test events
    if not os.path.exists(r.tests_path):
        raise Fail(f"no test file at {os.path.relpath(r.tests_path, ROOT)}")
    try:
        r.tests = yaml.safe_load(open(r.tests_path, encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise Fail(f"test file is invalid YAML: {str(e).splitlines()[0]}")
    pos, neg = r.tests.get("positive") or [], r.tests.get("negative") or []
    if len(pos) < 2 or len(neg) < 1:
        raise Fail(f"needs at least 2 positive and 1 negative test events (has {len(pos)} and {len(neg)})")
    for kind, items in (("positive", pos), ("negative", neg)):
        for i, t in enumerate(items, 1):
            src = t.get("source") or {}
            if not isinstance(t.get("event"), dict) or not t["event"]:
                raise Fail(f"{kind} test {i} has no event")
            if src.get("kind") not in SOURCE_KINDS or not src.get("ref"):
                raise Fail(f"{kind} test {i} has no source kind ({', '.join(sorted(SOURCE_KINDS))}) and ref")
    inspired = _norm_url(r.raw["inspired_by"])
    independent = [t for t in pos if t["source"]["kind"] != "article" and _norm_url(t["source"]["ref"]) != inspired]
    if not independent:
        raise Fail("every positive test event comes from the inspiring article; at least one must come from elsewhere")
    notes.append(f"{len(pos)} positive ({len(independent)} independent of the inspiring article), {len(neg)} negative")
    return notes


def convert(r: Rule) -> list[str]:
    pipeline = splunk_windows_pipeline() if r.sigma.logsource.product == "windows" else None
    try:
        r.spl = SplunkBackend(processing_pipeline=pipeline).convert_rule(r.sigma)
    except SigmaError as e:
        raise Fail(f"Splunk conversion failed: {e}")
    if not r.spl or not all(q.strip() for q in r.spl):
        raise Fail("Splunk conversion returned an empty search")
    return ["converted to Splunk SPL" + (" with the Windows pipeline" if pipeline else "")]


def unit(r: Rule) -> list[str]:
    try:
        r.sql = sqliteBackend().convert_rule(r.sigma)
    except SigmaError as e:
        raise Fail(f"SQLite conversion for testing failed: {e}")
    pos, neg = r.tests["positive"], r.tests["negative"]
    events = [t["event"] for t in pos] + [t["event"] for t in neg]
    try:
        hits = _run_sql(r.sql, events, r.fields)
    except sqlite3.Error as e:
        raise Fail(f"test query failed in SQLite: {e}")
    problems = []
    for i, t in enumerate(pos):
        r.unit.append({"kind": "positive", "matched": i in hits, "source": t["source"]})
        if i not in hits:
            problems.append(f"positive {i + 1} ({t['source']['kind']}: {t['source']['ref']}) did not match")
    for j, t in enumerate(neg):
        matched = (len(pos) + j) in hits
        r.unit.append({"kind": "negative", "matched": matched, "source": t["source"]})
        if matched:
            problems.append(f"negative {j + 1} ({t['source']['kind']}: {t['source']['ref']}) matched")
    if problems:
        raise Fail("; ".join(problems))
    return [f"{len(pos)} positives matched, {len(neg)} negatives did not"]


def fp(r: Rule) -> list[str]:
    name = f"{r.sigma.logsource.product}_{r.sigma.logsource.category}.jsonl"
    path = os.path.join(BENIGN_DIR, name)
    if not os.path.exists(path):
        raise Fail(f"no benign event set for this log source (detections/benign/{name})")
    events = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
    hits = sorted(_run_sql(r.sql, events, r.fields))
    limit = FP_LIMIT[r.raw["level"]]
    r.fp = {"set": f"detections/benign/{name}", "events": len(events), "matches": len(hits), "limit": limit,
            "examples": [events[i] for i in hits[:3]]}
    if len(hits) > limit:
        raise Fail(f"{len(hits)} of {len(events)} benign events matched; the limit for level {r.raw['level']} is {limit}")
    return [f"{len(hits)} of {len(events)} benign events matched (limit {limit})"]


def lab(r: Rule) -> list[str]:
    return ["not built yet: waits for the lab cloud (AWS or Azure) to be chosen"]


RUNNERS = {"lint": lint, "metadata": metadata, "convert": convert, "unit": unit, "fp": fp, "lab": lab}


def run(rule_path: str, tests_path: str) -> tuple[Rule, list[dict]]:
    """Run stages 1-6. Returns the rule state and one result per stage."""
    r = Rule(rule_path, tests_path)
    results, failed = [], False
    for stage in ["lint", "metadata", "convert", "unit", "fp", "lab"]:
        if failed:
            results.append({"stage": stage, "status": "not run", "messages": []})
            continue
        t0 = time.perf_counter()
        try:
            msgs = RUNNERS[stage](r)
            status = "skipped" if stage == "lab" else "pass"
        except Fail as e:
            msgs, status, failed = [str(e)], "fail", True
        except Exception as e:  # a crash in a check is a failure, never a pass
            msgs, status, failed = [f"check crashed: {type(e).__name__}: {e}"], "fail", True
        results.append({"stage": stage, "status": status, "messages": msgs,
                        "seconds": round(time.perf_counter() - t0, 3)})
    return r, results
