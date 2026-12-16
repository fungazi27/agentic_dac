"""Write one review page per spot-check pick to research/case3/spotcheck/ (gitignored).

    pipeline/.venv/bin/python research/case3/tools/spotcheck.py

Groups: check that every listed article retells the same story, and that nothing
listed under "nearest outside" belongs in it. Singles: check that the article
really is its own story and not part of the nearest ones shown.
Picks were chosen where a wrong label would move the score most, or where the
call was hardest: the two biggest held-out stories, one main-set story from three
sources, and three articles left apart from close look-alikes.
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CASE3 = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(CASE3))  # "Agentic DaC"
sys.path.insert(0, os.path.join(ROOT, "pipeline"))
from case3 import group as g  # noqa: E402

SETS = {"main": ("2026-11-23", "2026-12-08"), "holdout": ("2026-12-08", "2026-12-11")}
GROUPS = [("holdout", "nemesiis"), ("holdout", "patch-tuesday-2026-12"), ("main", "cairn-zero-day")]
SINGLES = [("main", "c214a6735d", "Gartner Email Security MQ, kept apart from the Integrated SOC MQ story"),
           ("main", "ae6a9e994b", "Microsoft's ARTEX analysis, kept apart from the other four ARTEX stories"),
           ("holdout", "965263ef58", "DoorDash breach, kept apart from Rapid7's AI holiday-fraud post")]
LEAD = 60  # words of opening text shown
NEAREST = 4

out_dir = os.path.join(CASE3, "spotcheck")
os.makedirs(out_dir, exist_ok=True)
data = {}
for s, (lo, hi) in SETS.items():
    arts = g.load_articles(lo, hi)
    labels = json.load(open(os.path.join(CASE3, "labels", f"{s}.json"), encoding="utf-8"))
    where = {}
    for st in labels["stories"]:
        for a in st["articles"]:
            where[a] = st["key"]
        for a in st["maybe"]:
            where[a] = st["key"] + " (maybe)"
    for r in labels["roundups"]:
        where[r["article"]] = "roundup"
    data[s] = ({a["id"]: a for a in arts}, g.tfidf_vectors(arts), labels, where)


def line(a, sim=None, label=None):
    bits = [f"`{a['id']}`", f"[{a['title']}]({a['url_norm'] if a['url_norm'].startswith('http') else 'https://' + a['url_norm']})",
            f"{a['source']}, {a['published'][:10]}"]
    if sim is not None:
        bits.append(f"similarity {sim:.2f}")
    if label:
        bits.append(f"labeled: {label}")
    return "- " + " · ".join(bits)


def lead(a):
    words = a["text"].split()
    return " ".join(words[:LEAD]) + (" …" if len(words) > LEAD else "")


def nearest(s, ids, exclude):
    arts, vec, _, where = data[s]
    best = {}
    for i in ids:
        for b, art in arts.items():
            if b in exclude:
                continue
            sim = g.cosine(vec[i], vec[b])
            if sim > best.get(b, 0):
                best[b] = sim
    top = sorted(best.items(), key=lambda kv: -kv[1])[:NEAREST]
    return [line(arts[b], sim, where.get(b, "on its own")) for b, sim in top]


written = []
for s, key in GROUPS:
    arts, _, labels, _ = data[s]
    st = next(x for x in labels["stories"] if x["key"] == key)
    rel = [r for r in labels["related"] if key in r["stories"]]
    L = [f"# Group: {st['title']}", "", f"- Set: {s} · Story key: `{key}` · Articles: {len(st['articles'])}", ""]
    if st["note"]:
        L += [f"- Note: {st['note']}", ""]
    L += ["## Check", "", "1. Does every article below retell this one story?",
          "2. Should any `maybe` article be a full member, or be dropped?",
          "3. Does anything under \"Nearest outside\" belong in it?", "", "## Members", ""]
    for a in st["articles"]:
        L += [line(arts[a]), f"  > {lead(arts[a])}"]
    if st["maybe"]:
        L += ["", "## Maybe (pairs neither right nor wrong)", ""]
        for a in st["maybe"]:
            L += [line(arts[a]), f"  > {lead(arts[a])}"]
    if rel:
        L += ["", "## Related stories (pairs neither right nor wrong)", ""]
        L += [f"- {' / '.join(r['stories'])}: {r['note']}" for r in rel]
    members = set(st["articles"]) | set(st["maybe"])
    L += ["", "## Nearest outside (by text similarity to any member)", ""]
    L += nearest(s, st["articles"], members)
    path = os.path.join(out_dir, f"group_{key}.md")
    open(path, "w", encoding="utf-8").write("\n".join(L) + "\n")
    written.append(path)

for s, aid, why in SINGLES:
    arts, _, _, where = data[s]
    a = arts[aid]
    L = [f"# Single: {a['title']}", "", f"- Set: {s} · {why}",
         f"- Labeled: {where.get(aid, 'on its own')}", "",
         "## Check", "", "Is this its own story, or should it be grouped with one of the nearest articles?", "",
         "## Article", "", line(a), f"  > {lead(a)}", "", "## Nearest articles", ""]
    L += nearest(s, [aid], {aid})
    path = os.path.join(out_dir, f"single_{aid}.md")
    open(path, "w", encoding="utf-8").write("\n".join(L) + "\n")
    written.append(path)

for p in written:
    print(os.path.relpath(p, ROOT))
