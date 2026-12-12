"""Turn tools/specs.py into labels/<key>.json (same format as the v1 test set).
Run from holdout/: python tools/build.py"""
import json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); os.chdir(ROOT)
fetched = {r["key"]: r for r in json.load(open("tools/fetched.json")) if "title" in r}
FOCUS = {"md5", "sha1", "sha256", "ipv4", "domain"}
LOOKS = {"docker_digest": "sha256", "git_commit": "sha1", "imphash": "md5", "section_hash": "sha256"}
OUT = []; CUR = {}
def norm(v): return re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", v).lower()
def H(kind):
    n = {"md5": 32, "sha1": 40, "sha256": 64}[kind]
    return sorted({m.lower() for m in re.findall(rf"(?<![0-9a-fA-Fx]){'[0-9a-fA-F]'*1}{{{n}}}(?![0-9a-fA-F])".replace("{'[0-9a-fA-F]'*1}","[0-9a-fA-F]"), CUR["text"])})
def A(key, actor, has_iocs, iocs=(), excluded=(), lookalikes=()):
    f = fetched[key]; text = CUR["text"]
    recs, seen = [], set()
    for t in iocs:
        value, typ, role = norm(t[0]), t[1], t[2]
        if value in seen: sys.exit(f"duplicate {value} in {key}")
        seen.add(value)
        if value not in norm(text): print(f"WARN {key}: not in text: {value}")
        r = {"value": value, "type": typ, "in_focus": typ in FOCUS, "source_url": f["url"], "article_date": (f.get("date") or "")[:10], "role": role}
        if actor: r["actor_or_campaign"] = actor
        recs.append(r)
    for value, typ in lookalikes:
        recs.append({"value": value.lower(), "type": typ, "in_focus": False, "looks_like": LOOKS[typ], "source_url": f["url"],
                     "article_date": (f.get("date") or "")[:10]})
    OUT.append({"id": key, "source": f["source"], "url": f["url"], "title": f.get("title", ""), "article_date": (f.get("date") or "")[:10],
                "has_iocs": has_iocs, "actor_or_campaign": actor, "iocs": recs,
                "excluded_lookalikes": [{"value": norm(v), "reason": why} for v, why in excluded],
                "labeled_by": "Claude (Opus 5.5), alone, before running the extractor", "labeled_on": "2026-12-10"})
src = open("tools/specs.py").read()
blocks = re.split(r"\n(?=A\(\")", src)
for b in blocks:
    m = re.match(r'A\("(\w+)"', b)
    if not m: continue
    CUR["text"] = open(f"articles/text/{m.group(1)}.txt").read()
    # helpers that depend on the article text
    SECTION_HASHES = sorted({h.lower() for h in re.findall(r"^\s*(?:\.\w+|_RDATA|\+ 0x[0-9a-f]+)\s+[\d,]+\s+([0-9a-fA-F]{64})", CUR["text"], re.M)})
    DEFANGED_IPS = sorted({norm(i) for i in re.findall(r"(?<![\d.])(\d{1,3}(?:\[\.\]|\.)\d{1,3}(?:\[\.\]|\.)\d{1,3}\[\.\]\d{1,3})(?![\d.])", CUR["text"])}
                          | {norm(i) for i in re.findall(r"(?<![\d.\[])(\d{1,3}\[\.\]\d{1,3}\[\.\]\d{1,3}\[\.\]\d{1,3})(?![\d.])", CUR["text"])})
    DEFANGED_DOMAINS = sorted({norm(d) for d in re.findall(r"(?<![\w-])((?:[a-z0-9-]+(?:\.|\[\.\]))*[a-z0-9-]+\[\.\][a-z]{2,24})(?![\w-])", CUR["text"], re.I)})
    exec(b)
for a in OUT:
    json.dump(a, open(f"labels/{a['id']}.json", "w"), indent=1, ensure_ascii=False)
foc = [i for a in OUT for i in a["iocs"] if i["in_focus"]]
from collections import Counter
print(len(OUT), "articles,", len(foc), "in-focus IoCs", dict(Counter(i["type"] for i in foc)),
      "|", sum(1 for a in OUT for i in a["iocs"] if "looks_like" in i), "look-alikes,", sum(len(a["excluded_lookalikes"]) for a in OUT), "excluded")
