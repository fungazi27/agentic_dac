"""Build labels/<id>.json from tools/specs.py and check them.

Checks: every technique ID exists in the pinned ATT&CK (attack/techniques.tsv)
and is active (not revoked or deprecated); every quote appears verbatim in the
article text (whitespace and quote characters normalised); no technique is
listed twice in one article. Run from research/case2/: python tools/build.py
"""
import json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); os.chdir(ROOT)
PHASE1 = os.path.join("..", "phase1")
TECH = {}
for line in open("attack/techniques.tsv").read().splitlines()[1:]:
    tid, name, tactics, status = line.split("\t")
    TECH[tid] = (name, tactics, status)
LABELS = {}
for s in ("testset", "holdout", "holdout2"):
    for f in os.listdir(os.path.join(PHASE1, s, "labels")):
        d = json.load(open(os.path.join(PHASE1, s, "labels", f)))
        LABELS[d["id"]] = (s, d)

def norm(t):
    t = t.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    t = t.replace("‑", "-").replace("–", "-").replace("—", "-").replace(" ", " ")
    return re.sub(r"\s+", " ", t).strip().lower()

OUT, ERR = [], []
def B(tid, conf, *quotes, actor=None):
    return {"technique": tid, "confidence": conf, "quotes": list(quotes), "actor": actor}
def A(tid, reason):
    return {"technique": tid, "reason": reason}
def ARTICLE(key, set_name, actor, behaviors=(), acceptable=(), notes=""):
    src_set, d = LABELS[key]
    text = norm(open(os.path.join(PHASE1, src_set, "articles", "text", f"{key}.txt")).read())
    seen, recs = set(), []
    for b in behaviors:
        tid = b["technique"]
        if tid not in TECH: ERR.append(f"{key}: unknown technique {tid}"); continue
        name, tactics, status = TECH[tid]
        if status != "active": ERR.append(f"{key}: {tid} is {status}")
        if tid in seen: ERR.append(f"{key}: {tid} listed twice")
        if b["confidence"] not in ("high", "medium", "low"): ERR.append(f"{key}: {tid} bad confidence")
        if not b["quotes"]: ERR.append(f"{key}: {tid} has no quote")
        for q in b["quotes"]:
            if norm(q) not in text: ERR.append(f"{key}: {tid} quote not in text: {q[:70]}")
        seen.add(tid)
        recs.append({"technique": tid, "name": name, "tactics": tactics.split(","), **{k: v for k, v in b.items() if k != "technique" and v is not None}})
    acc = []
    for a in acceptable:
        if a["technique"] not in TECH: ERR.append(f"{key}: unknown acceptable {a['technique']}")
        elif TECH[a["technique"]][2] != "active": ERR.append(f"{key}: acceptable {a['technique']} is {TECH[a['technique']][2]}")
        elif a["technique"] in seen: ERR.append(f"{key}: {a['technique']} both labeled and acceptable")
        else: acc.append({**a, "name": TECH[a["technique"]][0]})
    OUT.append({"id": key, "set": set_name, "source": d["source"], "url": d["url"], "title": d["title"],
                "article_date": d["article_date"], "text_from": f"research/phase1/{src_set}/articles/text/{key}.txt",
                "actor_or_campaign": actor, "has_behaviors": bool(recs), "behaviors": recs, "acceptable": acc,
                "notes": notes, "attack_version": "enterprise 20.1",
                "labeled_by": "Claude (Opus 5.5), before any extractor existed", "labeled_on": "2026-12-12"})

exec(open("tools/specs.py").read())
for e in ERR: print("ERROR", e)
if ERR: sys.exit(1)
os.makedirs("labels", exist_ok=True)
for r in OUT:
    json.dump(r, open(f"labels/{r['id']}.json", "w"), indent=2, ensure_ascii=False)
for s in ("main", "holdout"):
    rs = [r for r in OUT if r["set"] == s]
    print(f"{s}: {len(rs)} articles, {sum(r['has_behaviors'] for r in rs)} with behaviors, "
          f"{sum(len(r['behaviors']) for r in rs)} labeled techniques, {sum(len(r['acceptable']) for r in rs)} acceptable")
