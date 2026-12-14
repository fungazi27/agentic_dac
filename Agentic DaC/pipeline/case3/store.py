"""Case 3 evidence store: every claim with its sources, dates, stories and confidence.

    python -m case3.store build                  # rebuild data/evidence.db from the Case 1 ledger
    python -m case3.store show sha256:<hash>     # one claim and its evidence (type:value)
    python -m case3.store show T1059.001
    python -m case3.store top                    # claims with the most independent stories
    python -m case3.store stories                # stories with more than one article

The store is derived data (Decision Log 2026-12-14): `build` drops and rebuilds it
from the Case 1 ledger, so it never drifts from the articles. It reads the ledger
and only writes the ledger's `story_id` column.

Claims, for now:
- IoCs: the Case 1 rules' output, already in the ledger (hashes, IPv4, domains).
- ATT&CK techniques the article states itself (Case 2 `extract.py`). The Case 2
  model step adds prose behaviors once it has been scored.

Support and confidence are computed when read, not stored, so they can't go
stale. Support is the number of distinct stories reporting a claim. Inside one
story, the earliest article reporting the claim is its origin (ties go to the
higher-tier source); the other articles in that story are echoes.

Confidence (Decision Log 2026-12-14):
- high: extracted with high confidence from a tier 1 origin, or reported in 2 or
  more independent stories
- medium: one story, tier 1 or 2 origin, extraction confidence medium or better
- low: everything else
A claim seen only in tier 3 sources is never above low.
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from collections import defaultdict

from case1.ledger import DEFAULT_DB as LEDGER_DB
from case2.extract import extract as stated_techniques

from .group import group, links, load_articles

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
DEFAULT_DB = os.path.join(DATA, "evidence.db")
TIERS = os.path.normpath(os.path.join(HERE, "..", "..", "research", "case3", "source_tiers.tsv"))
DEFAULT_TIER = 3
LEVELS = {"low": 0, "medium": 1, "high": 2}

SCHEMA = """
CREATE TABLE sources (
    name    TEXT PRIMARY KEY,
    tier    INTEGER NOT NULL,      -- 1 primary, 2 reporting, 3 other
    reason  TEXT
);
CREATE TABLE stories (
    id          TEXT PRIMARY KEY,  -- article ID of the story's earliest article
    title       TEXT,              -- title of the article with the most links in the story
    first_seen  TEXT,
    last_seen   TEXT,
    articles    INTEGER,
    sources     INTEGER
);
CREATE TABLE story_articles (
    story_id   TEXT NOT NULL REFERENCES stories(id),
    article_id TEXT NOT NULL,
    url_norm   TEXT NOT NULL,
    source     TEXT,
    title      TEXT,
    published  TEXT,
    linked_by  TEXT,               -- strongest link into the story: entity:<keys> or text, with score
    PRIMARY KEY (article_id)
);
CREATE TABLE claims (
    id     INTEGER PRIMARY KEY,
    type   TEXT NOT NULL,          -- md5, sha1, sha256, ipv4, domain, technique
    value  TEXT NOT NULL,          -- the IoC, or the technique ID
    name   TEXT,                   -- technique name
    UNIQUE (type, value)
);
CREATE TABLE claim_evidence (
    claim_id    INTEGER NOT NULL REFERENCES claims(id),
    article_id  TEXT NOT NULL,
    story_id    TEXT NOT NULL,
    source      TEXT,
    published   TEXT,
    quote       TEXT,              -- context line (IoC) or evidence quote (technique)
    method      TEXT,              -- rules (Case 1), stated or model (Case 2)
    confidence  TEXT,              -- extraction confidence: high, medium, low
    role        TEXT,              -- origin (first in its story) or echo
    PRIMARY KEY (claim_id, article_id)
);
CREATE INDEX evidence_story ON claim_evidence(story_id);
"""


def load_tiers(path: str = TIERS) -> dict[str, tuple[int, str]]:
    tiers = {}
    if os.path.exists(path):
        for line in open(path, encoding="utf-8").read().splitlines()[1:]:
            name, tier, reason = line.split("\t")
            tiers[name] = (int(tier), reason)
    return tiers


def build(db_path: str = DEFAULT_DB, ledger_path: str = LEDGER_DB, start: str = "0000", end: str = "9999") -> dict:
    """Rebuild the store from the ledger. Returns counts."""
    arts = load_articles(start, end, ledger_path)
    tiers = load_tiers()
    assign = group(arts)
    by_id = {a["id"]: a for a in arts}

    # The strongest link that brought each article into its story, for the record,
    # and how many links each article has inside its story (the most-linked one
    # gives the story its title).
    best_link: dict[str, str] = {}
    degree: dict[str, int] = defaultdict(int)
    for a, b, why, score in links(arts):
        if assign[a] != assign[b]:
            continue
        for x in (a, b):
            degree[x] += 1
            label = f"{why} ({score:.2f})"
            if x not in best_link or why.startswith("entity") and not best_link[x].startswith("entity"):
                best_link[x] = label

    if os.path.exists(db_path):
        os.remove(db_path)
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    db = sqlite3.connect(db_path)
    db.executescript(SCHEMA)

    names = {a["source"] for a in arts} | set(tiers)
    db.executemany("INSERT INTO sources VALUES (?,?,?)",
                   [(n, *tiers.get(n, (DEFAULT_TIER, "not reviewed yet"))) for n in sorted(names)])

    members = defaultdict(list)
    for a in arts:
        members[assign[a["id"]]].append(a)
    for sid, group_arts in members.items():
        group_arts.sort(key=lambda a: a["published"])
        central = max(group_arts, key=lambda a: (degree[a["id"]], -group_arts.index(a)))
        db.execute("INSERT INTO stories VALUES (?,?,?,?,?,?)",
                   (sid, central["title"], group_arts[0]["published"], group_arts[-1]["published"],
                    len(group_arts), len({a["source"] for a in group_arts})))
        db.executemany("INSERT INTO story_articles VALUES (?,?,?,?,?,?,?)",
                       [(sid, a["id"], a["url_norm"], a["source"], a["title"], a["published"],
                         best_link.get(a["id"])) for a in group_arts])

    # Claims and evidence.
    ledger = sqlite3.connect(ledger_path)
    ledger.row_factory = sqlite3.Row
    ioc_rows = defaultdict(list)
    for r in ledger.execute("SELECT url_norm, type, value, context FROM iocs"):
        ioc_rows[r["url_norm"]].append(r)
    claim_ids: dict[tuple[str, str], int] = {}

    def claim(ctype: str, value: str, name: str | None = None) -> int:
        key = (ctype, value)
        if key not in claim_ids:
            cur = db.execute("INSERT INTO claims (type, value, name) VALUES (?,?,?)", (ctype, value, name))
            claim_ids[key] = cur.lastrowid
        return claim_ids[key]

    evidence = []
    for a in arts:
        for r in ioc_rows.get(a["url_norm"], []):
            evidence.append((claim(r["type"], r["value"].lower()), a, (r["context"] or "")[:300], "rules", "high"))
        for t in stated_techniques(a["text"]):
            evidence.append((claim("technique", t["technique"], t["name"]), a, t["quotes"][0], t["method"],
                             t["confidence"]))

    # Origin: earliest article in the story reporting the claim; ties go to the better tier.
    first: dict[tuple[int, str], tuple] = {}
    for cid, a, *_ in evidence:
        key = (cid, assign[a["id"]])
        rank = (a["published"], tiers.get(a["source"], (DEFAULT_TIER,))[0])
        if key not in first or rank < first[key][0]:
            first[key] = (rank, a["id"])
    db.executemany("INSERT OR IGNORE INTO claim_evidence VALUES (?,?,?,?,?,?,?,?,?)", [
        (cid, a["id"], assign[a["id"]], a["source"], a["published"], quote, method, conf,
         "origin" if first[(cid, assign[a["id"]])][1] == a["id"] else "echo")
        for cid, a, quote, method, conf in evidence])

    for sid, group_arts in members.items():
        ledger.executemany("UPDATE articles SET story_id=? WHERE url_norm=?",
                           [(sid, a["url_norm"]) for a in group_arts])
    ledger.commit()
    ledger.close()
    db.commit()
    counts = {
        "articles": len(arts),
        "stories": len(members),
        "multi_article_stories": sum(len(v) > 1 for v in members.values()),
        "claims": len(claim_ids),
        "evidence": db.execute("SELECT COUNT(*) FROM claim_evidence").fetchone()[0],
    }
    db.close()
    return counts


def confidence(origins: list[dict]) -> str:
    """Confidence of a claim from its origin evidence rows (one per story).

    Each row needs: tier (of the origin's source) and confidence (extraction).
    """
    if not origins:
        return "low"
    best_tier = min(o["tier"] for o in origins)
    if best_tier >= 3:
        return "low"
    if len(origins) >= 2:
        return "high"
    o = origins[0]
    if o["tier"] == 1 and o["confidence"] == "high":
        return "high"
    if o["tier"] <= 2 and LEVELS.get(o["confidence"], 0) >= LEVELS["medium"]:
        return "medium"
    return "low"


def claim_summary(db: sqlite3.Connection, claim_id: int) -> dict:
    """Support, confidence and evidence for one claim."""
    db.row_factory = sqlite3.Row
    c = dict(db.execute("SELECT * FROM claims WHERE id=?", (claim_id,)).fetchone())
    rows = [dict(r) for r in db.execute(
        "SELECT e.*, s.tier, st.title AS story_title FROM claim_evidence e "
        "JOIN sources s ON s.name = e.source JOIN stories st ON st.id = e.story_id "
        "WHERE e.claim_id=? ORDER BY e.published", (claim_id,))]
    origins = [r for r in rows if r["role"] == "origin"]
    c.update(stories=len({r["story_id"] for r in rows}), articles=len(rows),
             sources=len({r["source"] for r in rows}), confidence=confidence(origins), evidence=rows)
    return c


def find_claim(db: sqlite3.Connection, text: str) -> list[int]:
    if ":" in text and not text.upper().startswith("T"):
        ctype, value = text.split(":", 1)
        q = db.execute("SELECT id FROM claims WHERE type=? AND value=?", (ctype.lower(), value.lower()))
    else:
        q = db.execute("SELECT id FROM claims WHERE value=? COLLATE NOCASE", (text,))
    return [r[0] for r in q]


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    s = sub.add_parser("show")
    s.add_argument("claim", help="type:value for an IoC (sha256:..., ipv4:...), or a technique ID")
    t = sub.add_parser("top")
    t.add_argument("--limit", type=int, default=20)
    sub.add_parser("stories")
    ap.add_argument("--db", default=DEFAULT_DB)
    args = ap.parse_args()

    if args.cmd == "build":
        for k, v in build(args.db).items():
            print(f"{k}: {v}")
        return
    if not os.path.exists(args.db):
        sys.exit("no store yet: run `python -m case3.store build`")
    db = sqlite3.connect(args.db)

    if args.cmd == "show":
        ids = find_claim(db, args.claim)
        if not ids:
            sys.exit("no such claim")
        for cid in ids:
            c = claim_summary(db, cid)
            print(f"{c['type']} {c['value']} {c['name'] or ''}".rstrip())
            print(f"  confidence {c['confidence']}: {c['stories']} stories, {c['sources']} sources, {c['articles']} articles")
            for r in c["evidence"]:
                print(f"  - {r['published'][:10]} {r['source']} (tier {r['tier']}, {r['role']}, {r['method']} {r['confidence']})")
                print(f"    story: {r['story_title'][:80]}")
                print(f"    {r['quote'][:160]}")
    elif args.cmd == "top":
        ids = [r[0] for r in db.execute(
            "SELECT claim_id FROM claim_evidence GROUP BY claim_id "
            "ORDER BY COUNT(DISTINCT story_id) DESC, COUNT(*) DESC LIMIT ?", (args.limit,))]
        print("stories  articles  sources  confidence  claim")
        for cid in ids:
            c = claim_summary(db, cid)
            print(f"  {c['stories']:5}  {c['articles']:8}  {c['sources']:7}  {c['confidence']:10}  "
                  f"{c['type']} {c['value']} {c['name'] or ''}")
    elif args.cmd == "stories":
        db.row_factory = sqlite3.Row
        for st in db.execute("SELECT * FROM stories WHERE articles > 1 ORDER BY articles DESC, first_seen"):
            print(f"{st['articles']:3} articles, {st['sources']:2} sources  {st['first_seen'][:10]}  {st['title'][:80]}")


if __name__ == "__main__":
    main()
