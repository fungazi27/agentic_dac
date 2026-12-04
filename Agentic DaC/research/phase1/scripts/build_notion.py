import json, re
from collections import Counter
from datetime import datetime, timedelta
from urllib.parse import urlparse
raw = json.load(open("feeds_raw.json")); now = datetime.fromisoformat(raw["pulled_at"])
sample = {r["feed"]: r for r in json.load(open("articles/sample_results.json"))}
FIX = {"Ars Technica Security": "OK", "Google Safety & Security": "OK", "Okta Security": "OK", "Troy Hunt": "OK", "Eclypsium": "redirect", "ISC SANS": "error", "SentinelOne": "blocked"}
urlcount = Counter(f["feed_url"] for f in raw["feeds"])
def esc(s): return (s or "").replace("|", "\\|").replace("\n", " ")
rows = []; seen = set()
for f in raw["feeds"]:
    if f["feed_url"] in seen: continue
    seen.add(f["feed_url"])
    ents = f.get("entries", [])
    site = f.get("site_link") if (f.get("site_link") or "").startswith("http") else f"https://{urlparse(f.get('final_url') or f['feed_url']).hostname}/"
    site = site.replace("https://", "").replace("http://", "").rstrip("/")
    rel = []
    if f.get("error"): rel.append(f"BROKEN: {f['error'].split(' [')[0].split(': <')[0][:40]}")
    elif not ents: rel.append("No entries" + (" (bad XML)" if f.get("bozo") else ""))
    dates = [datetime.fromisoformat(e["published"] or e["updated"]) for e in ents if e["published"] or e["updated"]]
    if ents:
        if dates:
            last = max(dates); age = (now - last).days
            n30 = sum(1 for d in dates if now - d <= timedelta(days=30))
            span = (now - min(dates)).days
            ppd = (f"{n30/30:.1f}" if n30 >= 3 else "<0.1") if span >= 30 or n30 == 0 else f"≥{n30/30:.1f}*"
            if n30 == 0: ppd = "0"
            rel.append(f"Last {last.date()}" + (" (stale)" if age > 365 else " (quiet)" if age > 180 else ""))
        else:
            ppd = "Unknown (no dates)"; rel.append("No dates")
        if f.get("bozo"): rel.append("XML errors")
    else:
        ppd = "n/a"
    if urlcount[f["feed_url"]] > 1: rel.append("Listed twice")
    # link targets
    fh = urlparse(f["feed_url"]).hostname or ""
    hosts = Counter(urlparse(e["link"]).hostname or "" for e in ents)
    if not ents: link = "n/a"
    elif hosts.get("", 0) > len(ents) / 2: link = "Relative path (broken)"
    elif hosts.get("localhost", 0): link = "localhost (broken)"
    else:
        h, _ = hosts.most_common(1)[0]
        b = lambda x: ".".join(x.split(".")[-2:])
        link = "Own site" if b(h) == b(fh) else f"Article on {h}"
        if any("medium.com" in x for x in hosts): link = "Medium post"
    fmt = []
    if ents:
        full = sum(1 for e in ents if e["content_len"] > 2000)
        fmt.append("Full text" if full > len(ents) / 2 else "Summary")
        fmt.append(f.get("version", "").upper() and "")
    s = sample.get(f["name"]); res = FIX.get(f["name"], s["result"]) if s else None
    if s:
        pay = "Bot check (429)" if res == "blocked" else "None"
        if res == "redirect": fmt.append("Post was a video")
        if f["name"] == "ISC SANS": fmt.append("Needs Accept */*")
        how = "Feed + article"
    else:
        pay = "–"; how = "Feed"
    rows.append([f["name"], site, ppd, link, pay, ", ".join(x for x in fmt if x), "; ".join(rel), how])
rows.sort(key=lambda r: r[0].lower())
md = "| Source | Site URL | Approx. posts per day | Link points to | Paywall or login | Format notes | Reliability notes | How I checked |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n"
md += "\n".join("| " + " | ".join(esc(c) for c in r) + " |" for r in rows)
open("notion_source_table.md", "w").write(md)
# collection log
log = []
for name, r in sample.items():
    res = FIX.get(name, r["result"]); res = {"OK": "OK", "redirect": "redirect", "blocked": "blocked", "error": "error"}.get(res, res)
    note = []
    if name in ("Ars Technica Security", "Google Safety & Security", "Okta Security", "Troy Hunt"): note.append("Short post; first auto-flagged as paywall/JS, checked by hand: fine")
    if name == "Eclypsium": note.append("Redirects to YouTube video, no article text")
    if name == "SentinelOne": note.append("Vercel bot checkpoint")
    if name == "ISC SANS": note.append("HTTP 406 from Accept: text/html; retry with */* works")
    iocs = {k: v for k, v in (r.get("iocs") or {}).items()}
    if iocs: note.append("Found: " + ", ".join(f"{v} {k}" for k, v in iocs.items()))
    if r.get("defang"): note.append("Defanged with [.]")
    if name == "Talos Intelligence": note.append("Hashes are the weekly 'most prevalent malware' footer, not article IoCs")
    if name == "Joshua Rogers": note.append("IP is placeholder 192.0.2.1")
    if name == "Compass Security Blog": note.append("IPs are 0.0.0.0 in config listings")
    if name == "PortSwigger": note.append("Hex values are example tokens, not IoCs")
    words = r.get("text_words", 0)
    clean = "Yes" if res == "OK" else "No"
    log.append([r["published"][:10], name, r["url"], res, f"{clean} ({words} words)" if r.get("status") else clean, "Yes (temporary scratch folder)" if r.get("key") else "No", "; ".join(note)])
extra = [
 ["Microsoft Security", "Unpacking the SoftwareOK attack chain", "IoC table; defanged hxxps[:]// and [.]; 28 SHA-256, 13 IPs, 9 ATT&CK IDs"],
 ["Microsoft Security", "Threat actors use AI-assisted framework to target Linux", "IoC table with caveat 'indicators describe this case, not permanent ownership'; 26 ATT&CK IDs"],
 ["Talos Intelligence", "UAT-10147", "IoCs are only in Talos' GitHub repo, not in the page"],
 ["ISC SANS", "Backdoored PHP Obfuscator", "IPs, defanged domains and plain URLs inline in prose; no IoC section"],
 ["Step Security", "PolinRider Malware Force-Pushed Into AsyncAPI...", "IoC table, NOT defanged; time windows per IP; Ethereum wallet as indicator"],
 ["Step Security", "WFX Phantom: The GitHub Actions Secret Stealer", "IoC table, partly defanged with ports/paths; Telegram chat/bot IDs, callback tokens; api.telegram.org (legit service)"],
]
link = {}
for f in raw["feeds"]:
    for e in f.get("entries", []):
        for n, t, _ in extra:
            if f["name"] == n and t.split("...")[0][:30].lower() in e["title"].lower(): link[(n, t)] = (e["link"], (e["published"] or e["updated"] or "")[:10])
for n, t, note in extra:
    u, d = link.get((n, t), ("", ""))
    log.append([d, n, u, "OK", "Yes", "No", "Threat-report sample: " + note])
log.sort(key=lambda r: (r[0], r[1]), reverse=True)
lmd = "| Date | Source | Article URL | Fetch result | Clean text? | Raw HTML saved? | Notes |\n| --- | --- | --- | --- | --- | --- | --- |\n" + "\n".join("| " + " | ".join(esc(c) for c in r) + " |" for r in log)
open("notion_log_table.md", "w").write(lmd)
print(len(rows), "sources;", len(log), "log rows;", len(md), len(lmd), "chars")
print("\n".join(md.splitlines()[:6])); print("\n".join(lmd.splitlines()[:4]))
print("missing extra links:", [k for k in [(n, t) for n, t, _ in extra] if k not in link])
