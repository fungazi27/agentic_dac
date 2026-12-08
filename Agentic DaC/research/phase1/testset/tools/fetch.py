import json, re, sys, time, urllib.request, hashlib
from urllib.parse import urlparse
import trafilatura, os
# Run from the testset/ folder: python tools/fetch.py  (needs trafilatura)
os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130 Safari/537.36"
RX = {"sha256": r"\b[a-fA-F0-9]{64}\b", "sha1": r"\b[a-fA-F0-9]{40}\b", "md5": r"\b[a-fA-F0-9]{32}\b",
      "ipv4": r"\b(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}\b", "defanged": r"\[\.\]|hxxp", "attack": r"\bT1\d{3}(?:\.\d{3})?\b", "cve": r"\bCVE-\d{4}-\d{4,7}\b"}
rows=[]; last={}
for ln in open("tools/cands.txt").read().split("\n"):
    if not ln: continue
    src,url=ln.split("|",1); host=urlparse(url).hostname
    if time.time()-last.get(host,0)<3: time.sleep(3)
    last[host]=time.time()
    row={"source":src,"url":url,"key":hashlib.sha1(url.encode()).hexdigest()[:10]}
    try:
        with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":UA,"Accept":"*/*"}),timeout=30) as r:
            html=r.read().decode("utf-8","replace"); row["status"]=r.status; row["final_url"]=r.geturl()
    except Exception as e:
        row["status"]=str(e)[:60]; rows.append(row); print(row["status"],url); continue
    open(f"articles/html/{row['key']}.html","w").write(html)
    meta=trafilatura.extract_metadata(html)
    row["title"]=(meta.title if meta else "") or ""
    row["date"]=(meta.date if meta else "") or ""
    text=trafilatura.extract(html,include_tables=True,favor_recall=True,include_links=False) or ""
    open(f"articles/text/{row['key']}.txt","w").write(text)
    row["words"]=len(text.split())
    row["hits"]={k:len(set(re.findall(v,text))) for k,v in RX.items() if re.search(v,text)}
    rows.append(row)
    print(f"{row['key']} {src[:10]:10} {row['words']:5}w {str(row['hits'])[:90]:90} {row['title'][:60]}",flush=True)
json.dump(rows,open("tools/fetched.json","w"),indent=1)
