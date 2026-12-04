"""Phase 1: fetch one recent article per source, keep raw HTML, extract text, profile IoC formats."""
import json, re, sys, time, urllib.request, hashlib, os
from collections import Counter
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse
import trafilatura

raw = json.load(open(sys.argv[1])); OUTDIR = sys.argv[2]; N = int(sys.argv[3])
os.makedirs(f"{OUTDIR}/html", exist_ok=True); os.makedirs(f"{OUTDIR}/text", exist_ok=True)
now = datetime.fromisoformat(raw["pulled_at"])
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130 Safari/537.36"

# newest entry per feed, only feeds with a post in the last 90 days, newest feeds first
cands = []
for f in raw["feeds"]:
    best = None
    for e in f.get("entries", []):
        d = e["published"] or e["updated"]
        if d and e["link"].startswith("http") and (best is None or d > best[0]): best = (d, e)
    if best and now - datetime.fromisoformat(best[0]) <= timedelta(days=90):
        cands.append((best[0], f["name"], best[1]))
seen = set(); sample = []
for d, n, e in sorted(cands, reverse=True):
    if e["link"] in seen: continue
    seen.add(e["link"]); sample.append((n, d, e))
sample = sample[:N]

DEF = {
    "hxxp": r"\bhxxps?\b", "[.]": r"\[\.\]|\(\.\)|\{\.\}", "[:]//": r"\[:\]//|\[://\]", "[at]/[@]": r"\[at\]|\[@\]",
}
RX = {
    "sha256": r"\b[a-fA-F0-9]{64}\b", "sha1": r"\b[a-fA-F0-9]{40}\b", "md5": r"\b[a-fA-F0-9]{32}\b",
    "ipv4": r"\b(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}\b", "cve": r"\bCVE-\d{4}-\d{4,7}\b",
    "url_or_domain_defanged": r"\b[a-z0-9-]+(?:\[\.\][a-z0-9-]+)+\b",
    "attack_technique": r"\bT1\d{3}(?:\.\d{3})?\b",
}
JS_HINTS = r"enable javascript|you need to enable javascript|requires javascript|<noscript>"
BLOCK_HINTS = r"just a moment\.\.\.|attention required|cf-chl|access denied|captcha|are you a robot|request blocked"
PAY_HINTS = r"subscribe to (continue|read)|to continue reading|create a free account to|sign in to read|members only|paywall"

rows = []
last_host_hit = {}
for name, d, e in sample:
    url = e["link"]; host = urlparse(url).hostname
    if time.time() - last_host_hit.get(host, 0) < 3: time.sleep(3)
    last_host_hit[host] = time.time()
    row = {"feed": name, "published": d, "url": url, "title": e["title"]}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html"})
        with urllib.request.urlopen(req, timeout=25) as r:
            body = r.read(); row["status"] = r.status; row["final_url"] = r.geturl(); ct = r.headers.get("Content-Type", "")
    except urllib.error.HTTPError as ex:
        body = ex.read() or b""; row["status"] = ex.code; ct = ex.headers.get("Content-Type", ""); row["final_url"] = url
    except Exception as ex:
        row.update(status=None, result="error", note=type(ex).__name__ + ": " + str(ex)[:80]); rows.append(row); continue
    html = body.decode("utf-8", "replace")
    key = hashlib.sha1(url.encode()).hexdigest()[:10]
    open(f"{OUTDIR}/html/{key}.html", "w").write(html)
    row.update(key=key, content_type=ct, html_kb=len(body) // 1024)
    text = trafilatura.extract(html, include_tables=True, include_comments=False, favor_recall=True) or ""
    open(f"{OUTDIR}/text/{key}.txt", "w").write(text)
    row["text_words"] = len(text.split())
    page_words = len(re.sub(r"<[^>]+>", " ", re.sub(r"(?is)<(script|style).*?</\1>", " ", html)).split())
    row["page_words"] = page_words
    low = html.lower()
    row["scripts"] = low.count("<script")
    if "pdf" in ct: res = "pdf"
    elif row["status"] in (401, 403, 429, 503) or re.search(BLOCK_HINTS, low[:20000]) and row["text_words"] < 200: res = "blocked"
    elif re.search(PAY_HINTS, low) and row["text_words"] < 400: res = "paywall"
    elif row["text_words"] < 150 and (re.search(JS_HINTS, low) or row["scripts"] > 15): res = "javascript-rendered"
    elif row["final_url"].rstrip("/") != url.rstrip("/") and urlparse(row["final_url"]).hostname != host: res = "redirect(OK)" if row["text_words"] >= 150 else "redirect"
    elif row["status"] and row["status"] >= 400: res = "error"
    elif row["text_words"] >= 150: res = "OK"
    else: res = "other(short)"
    row["result"] = res
    # boilerplate: share of page words not in extracted text
    row["boilerplate_pct"] = round(100 * (1 - min(row["text_words"], page_words) / page_words)) if page_words else None
    # indicator profile on extracted text + html structure
    row["defang"] = {k: len(re.findall(v, text, re.I)) for k, v in DEF.items() if re.search(v, text, re.I)}
    row["iocs"] = {k: len(set(re.findall(v, text, re.I))) for k, v in RX.items() if re.search(v, text, re.I)}
    row["html_pre_code"] = len(re.findall(r"<pre\b", low)); row["html_tables"] = len(re.findall(r"<table\b", low))
    row["ioc_heading"] = bool(re.search(r"indicators? of compromise|\biocs?\b", text, re.I))
    row["imgs_in_article"] = None
    rows.append(row)
    print(f"{res:20} {row.get('status')} words={row.get('text_words', 0):5} {name[:28]:28} iocs={row.get('iocs')} defang={row.get('defang')}", flush=True)

json.dump(rows, open(f"{OUTDIR}/sample_results.json", "w"), indent=1)
print("\nresults:", Counter(r["result"] for r in rows))
