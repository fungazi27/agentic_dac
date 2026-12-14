"""Case 3 story grouping: put articles that retell the same story together.

Free signals only (Decision Log 2026-12-14): two articles at most 14 days apart
are linked when they share a rare entity (a CVE ID or a Case 1 IoC) or when the
TF-IDF cosine similarity of their titles and openings is at or above a threshold.
Stories are the connected groups of linked articles.

Two sites retelling a story share its specific words; one site's own posts
share its house vocabulary (product names, boilerplate) even when the stories
differ. So pairs from the same source need a higher similarity.

Guards against linking or chaining unrelated stories:
- An article naming many CVEs (a Patch Tuesday list, a yearly review) is a digest
  for entity links: its CVEs don't link it to anything. Text similarity still can.
- An entity named by many articles in the window is common, not a story key.
- A CVE links two articles only if both name it in the title or opening, so a
  passing mention of another story's CVE doesn't link them.

    from case3.group import load_articles, group
    arts = load_articles("2026-11-23", "2026-12-08")
    stories = group(arts)          # {article_id: story_id}
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime

from case1.collect import strip_css_prefix
from case1.ledger import DEFAULT_DB

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "case1", "data")

WINDOW_DAYS = 14
THRESHOLD = 0.20          # TF-IDF cosine for articles from different sources; tuned on the main set only
SAME_SOURCE_THRESHOLD = 0.45  # one site's posts share its own vocabulary, so the bar is higher
LEAD_WORDS = 300          # words of body text used, after the title
TITLE_WEIGHT = 3          # title words count this many times
DIGEST_CVES = 8           # an article naming more CVEs than this is a digest for entity links
COMMON_ENTITY = 25        # an entity in more articles than this is not a story key

CVE = re.compile(r"\bCVE[-‑–]\d{4}[-‑–]\d{4,7}\b", re.I)
WORD = re.compile(r"[a-z0-9][a-z0-9\-]*[a-z0-9]")
STOP = set("""
a about above after again against all also am an and any are as at be because been before being below
between both but by can could did do does doing down during each few for from further had has have having
he her here hers him his how i if in into is it its itself just me more most my no nor not now of off on
once only or other our ours out over own same she should so some such than that the their theirs them then
there these they this those through to too under until up very was we were what when where which while who
whom why will with would you your yours new one two three first last week year years said says say may
also however including including use used using via according told like make makes made get gets got
https http www com html
""".split())


def article_id(url_norm: str) -> str:
    return hashlib.sha256(url_norm.encode()).hexdigest()[:10]


def load_articles(start: str, end: str, db_path: str = DEFAULT_DB) -> list[dict]:
    """Articles published in [start, end) with text, CVEs and IoCs, oldest first."""
    db = sqlite3.connect(db_path)
    db.row_factory = sqlite3.Row
    iocs = defaultdict(set)
    for r in db.execute("SELECT url_norm, type, value FROM iocs"):
        iocs[r["url_norm"]].add(f"{r['type']}:{r['value'].lower()}")
    out = []
    for r in db.execute("SELECT url_norm, source, title, published, text_path FROM articles "
                        "WHERE fetch_status='ok' AND published >= ? AND published < ? ORDER BY published",
                        (start, end)):
        text = strip_css_prefix(open(os.path.join(DATA, r["text_path"]), encoding="utf-8").read())
        fix = lambda found: {re.sub(r"[‑–]", "-", c.upper()) for c in found}
        cves = fix(CVE.findall(text + " " + (r["title"] or "")))
        lead_cves = fix(CVE.findall((r["title"] or "") + " " + " ".join(text.split()[:LEAD_WORDS])))
        out.append({"id": article_id(r["url_norm"]), "url_norm": r["url_norm"], "source": r["source"],
                    "title": r["title"] or "", "published": r["published"], "text": text,
                    "cves": cves, "lead_cves": lead_cves, "iocs": iocs.get(r["url_norm"], set())})
    db.close()
    return out


def _tokens(art: dict) -> list[str]:
    lead = " ".join(art["text"].split()[:LEAD_WORDS])
    words = [w for w in WORD.findall(lead.lower()) if w not in STOP and not w.isdigit()]
    title = [w for w in WORD.findall(art["title"].lower()) if w not in STOP and not w.isdigit()]
    return title * TITLE_WEIGHT + words


def tfidf_vectors(arts: list[dict]) -> dict[str, dict[str, float]]:
    """Unit-length TF-IDF vectors, with IDF from the articles given."""
    toks = {a["id"]: _tokens(a) for a in arts}
    df = Counter(t for ts in toks.values() for t in set(ts))
    n = len(arts)
    vecs = {}
    for aid, ts in toks.items():
        tf = Counter(ts)
        v = {t: (1 + math.log(c)) * math.log((1 + n) / (1 + df[t])) for t, c in tf.items()}
        norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
        vecs[aid] = {t: x / norm for t, x in v.items() if x > 0}
    return vecs


def cosine(a: dict[str, float], b: dict[str, float]) -> float:
    if len(a) > len(b):
        a, b = b, a
    return sum(x * b.get(t, 0.0) for t, x in a.items())


def _days(a: dict, b: dict) -> float:
    da = datetime.fromisoformat(a["published"])
    db_ = datetime.fromisoformat(b["published"])
    return abs((da - db_).total_seconds()) / 86400


def entities(art: dict) -> set[str]:
    """Story keys for entity links: CVEs named in the title or opening (unless the
    article is a digest) and IoCs."""
    keys = set(art["iocs"])
    if len(art["cves"]) <= DIGEST_CVES:
        keys |= {f"cve:{c}" for c in art["lead_cves"]}
    return keys


def links(arts: list[dict], threshold: float = THRESHOLD,
          same_source: float = SAME_SOURCE_THRESHOLD) -> list[tuple[str, str, str, float]]:
    """Every linked pair: (id_a, id_b, reason, score). reason is "entity" or "text"."""
    vecs = tfidf_vectors(arts)
    ents = {a["id"]: entities(a) for a in arts}
    freq = Counter(e for es in ents.values() for e in es)
    out = []
    for i, a in enumerate(arts):
        for b in arts[i + 1:]:
            if _days(a, b) > WINDOW_DAYS:
                continue
            shared = {e for e in ents[a["id"]] & ents[b["id"]] if freq[e] <= COMMON_ENTITY}
            sim = cosine(vecs[a["id"]], vecs[b["id"]])
            if shared:
                out.append((a["id"], b["id"], "entity:" + ",".join(sorted(shared)[:3]), sim))
            elif sim >= (same_source if a["source"] == b["source"] else threshold):
                out.append((a["id"], b["id"], "text", sim))
    return out


def group(arts: list[dict], threshold: float = THRESHOLD,
          same_source: float = SAME_SOURCE_THRESHOLD) -> dict[str, str]:
    """Map each article ID to a story ID: the ID of the earliest article in its group."""
    parent = {a["id"]: a["id"] for a in arts}
    order = {a["id"]: i for i, a in enumerate(arts)}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b, _, _ in links(arts, threshold, same_source):
        ra, rb = find(a), find(b)
        if ra != rb:
            if order[rb] < order[ra]:
                ra, rb = rb, ra
            parent[rb] = ra
    return {a["id"]: find(a["id"]) for a in arts}
