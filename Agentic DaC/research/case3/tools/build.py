"""Build labels/<set>.json from tools/specs.py and the Case 1 ledger, and check them.

Sets are read from the ledger by publish date: main is 2026-11-23 to 2026-12-07,
holdout is 2026-12-08 to 2026-12-10 (Decision Log 2026-12-14). Article IDs are the
first 10 hex characters of SHA-256 of the normalized URL.

Checks: every labeled ID is in its set; no article is in two stories; RELATED
names stories of the same set; a roundup is in no story. Run from research/case3/: python tools/build.py
"""
import hashlib, json, os, sqlite3, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); os.chdir(ROOT)
DB = os.path.join("..", "..", "pipeline", "case1", "data", "case1.db")
SETS = {"main": ("2026-11-23", "2026-12-08"), "holdout": ("2026-12-08", "2026-12-11")}

def aid(url_norm):
    return hashlib.sha256(url_norm.encode()).hexdigest()[:10]

db = sqlite3.connect(DB); db.row_factory = sqlite3.Row
ARTICLES = {s: [] for s in SETS}
for r in db.execute("SELECT url_norm, url, source, title, published FROM articles "
                    "WHERE fetch_status='ok' ORDER BY published"):
    for s, (lo, hi) in SETS.items():
        if lo <= (r["published"] or "")[:10] < hi:
            ARTICLES[s].append({"id": aid(r["url_norm"]), "url_norm": r["url_norm"], "source": r["source"],
                                "published": r["published"], "title": r["title"]})

STORIES = {s: [] for s in SETS}; REL = {s: [] for s in SETS}; ROUND = {s: [] for s in SETS}; ERR = []
def STORY(set_name, key, title, articles, maybe=(), note=""):
    STORIES[set_name].append({"key": key, "title": title, "articles": list(articles),
                              "maybe": list(maybe), "note": note})
def RELATED(set_name, a, b, note=""):
    REL[set_name].append({"stories": [a, b], "note": note})

def ROUNDUP(set_name, article, note=""):
    ROUND[set_name].append({"article": article, "note": note})

exec(open(os.path.join(HERE, "specs.py")).read())

for s in SETS:
    ids = {a["id"] for a in ARTICLES[s]}
    if len(ids) != len(ARTICLES[s]): ERR.append(f"{s}: article ID collision")
    seen = {}
    for st in STORIES[s]:
        for a in st["articles"] + st["maybe"]:
            if a not in ids: ERR.append(f"{s}/{st['key']}: {a} not in the set")
            if a in seen: ERR.append(f"{s}: {a} in both {seen[a]} and {st['key']}")
            seen[a] = st["key"]
    keys = {st["key"] for st in STORIES[s]}
    for r in REL[s]:
        for k in r["stories"]:
            if k not in keys: ERR.append(f"{s}: RELATED names unknown story {k}")
    for r in ROUND[s]:
        if r["article"] not in ids: ERR.append(f"{s}: roundup {r['article']} not in the set")
        if r["article"] in seen: ERR.append(f"{s}: roundup {r['article']} is also in story {seen[r['article']]}")
    pos = sum(len(st["articles"]) * (len(st["articles"]) - 1) // 2 for st in STORIES[s])
    n = len(ARTICLES[s])
    print(f"{s}: {n} articles, {len(STORIES[s])} labeled stories, {pos} same-story pairs of {n*(n-1)//2}")
    json.dump({"set": s, "published": SETS[s], "articles": ARTICLES[s], "stories": STORIES[s],
               "related": REL[s], "roundups": ROUND[s]}, open(os.path.join("labels", f"{s}.json"), "w"), indent=1, ensure_ascii=False)

if ERR:
    print("\n".join(ERR)); sys.exit(1)
print("all checks passed")
