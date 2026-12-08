"""Turn compact label specs (labels/*.py) into one JSON label file per article.
Each spec: A(key, actor, has_iocs, iocs=[(value,type,role,time_window)], excluded=[(value,reason)], attack_ids=[...], ttp_notes=str, notes=str)"""
import json, re, glob, sys, os
# Run from the testset/ folder: python tools/build.py
TOOLS = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(TOOLS)
fetched = {r["key"]: r for r in json.load(open(f"{TOOLS}/fetched.json"))}
fetched["29de21c8d6"] = {"key":"29de21c8d6","source":"Microsoft Security","url":"https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/","title":"Threat actors use AI-assisted framework to target Linux systems","date":"2026-12-01"}
def fang(v): return v.replace("[.]",".").replace("hxxp","http").replace("[:]",":").replace("(.)",".")
def defangs(v):
    yield v
    if re.fullmatch(r"[\d.]+", v): yield v.replace(".","[.]")
    yield v.replace(".","[.]").replace("http","hxxp").replace("://","[:]//")
    yield v.replace("http","hxxp").replace("://","[:]//").replace(".","[.]")
def context(text, v, hint=None):
    if hint: v = hint
    rx = re.escape(v).replace(r"\.", r"(?:\.|\[\.\])").replace("http", "h(?:tt|xx)p").replace("://", r"(?:://|\[:\]//)")
    m = re.search(rx, text)
    if m:
        i = m.start(); a = text.rfind("\n",0,i)+1; b = text.find("\n",i); b = len(text) if b<0 else b
        line = text[a:b].strip()
        return line if len(line) <= 300 else line[max(0,i-a-140):i-a+160]
    for cand in defangs(v):
        i = text.find(cand)
        if i >= 0:
            a = text.rfind("\n",0,i)+1; b = text.find("\n",i); b = len(text) if b<0 else b
            line = text[a:b].strip()
            return line if len(line) <= 300 else line[max(0,i-a-140):i-a+160]
    return None
OUT = []
# Current focus (Decision Log 2026-12-08): hashes, IPv4 addresses and domains.
FOCUS = {"md5", "sha1", "sha256", "ipv4", "domain"}
# Out-of-focus types whose values look like a focus type; an extractor that returns them as hashes is wrong.
LOOKS_LIKE = {"git_commit": "sha1", "git_blob": "sha1", "docker_digest": "sha256", "key_fingerprint": "sha256"}
def A(key, actor, has_iocs, iocs=(), excluded=(), attack_ids=(), ttp_notes="", notes="", linked=None):
    f = fetched[key]; text = open(f"{ROOT}/articles/text/{key}.txt").read()
    recs, seen = [], set()
    for t in iocs:
        value, typ, role, tw, hint = (list(t)+[None,None,None])[:5]
        value = fang(value)
        if value in seen: sys.exit(f"duplicate {value} in {key}")
        seen.add(value)
        ctx = context(text, value, hint)
        if ctx is None: print(f"WARN {key}: not found in text: {value}")
        r = {"value": value, "type": typ, "in_focus": typ in FOCUS, "source_url": f["url"], "article_date": (f.get("date") or "")[:10]}
        if actor: r["actor_or_campaign"] = actor
        if role: r["role"] = role
        if tw: r["time_window"] = tw
        if ctx: r["context"] = ctx
        if typ in LOOKS_LIKE: r["looks_like"] = LOOKS_LIKE[typ]
        recs.append(r)
    if attack_ids == "auto": attack_ids = sorted(set(re.findall(r"\bT1\d{3}(?:\.\d{3})?\b", text)))
    ex = [{"value": fang(v), "reason": why} for v, why in excluded]
    OUT.append({"id": key, "source": f["source"], "url": f["url"], "title": f.get("title",""), "article_date": (f.get("date") or "")[:10],
                "has_iocs": has_iocs, "actor_or_campaign": actor, "linked_iocs": linked, "iocs": recs, "excluded_lookalikes": ex,
                "ttp": {"attack_ids_stated": list(attack_ids), "notes": ttp_notes}, "notes": notes,
                "labeled_by": "Claude (Opus 5.5), alone", "labeled_on": "2026-12-08"})
for p in sorted(glob.glob(f"{TOOLS}/specs/*.py")): exec(open(p).read())
for a in OUT: json.dump(a, open(f"{ROOT}/labels/{a['id']}.json","w"), indent=1, ensure_ascii=False)
print(len(OUT), "articles,", sum(len(a["iocs"]) for a in OUT), "IoCs,", sum(len(a["excluded_lookalikes"]) for a in OUT), "excluded look-alikes")
