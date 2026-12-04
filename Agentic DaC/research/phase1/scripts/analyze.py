"""Phase 1 analysis of feeds_raw.json and the app's latest_cyber_news.json."""
import json, re, sys
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse

raw = json.load(open(sys.argv[1]))
app = json.load(open(sys.argv[2]))
now = datetime.fromisoformat(raw["pulled_at"])
feeds = raw["feeds"]

print("=== FEED HEALTH ===")
urls = Counter(f["feed_url"] for f in feeds)
names = Counter(f["name"] for f in feeds)
print("outlines:", len(feeds), "| unique URLs:", len(urls))
print("duplicate URLs:", {u: c for u, c in urls.items() if c > 1})
print("duplicate names (diff URL possible):", {n: c for n, c in names.items() if c > 1})
seen = set(); uniq = []
for f in feeds:
    if f["feed_url"] not in seen:
        seen.add(f["feed_url"]); uniq.append(f)
err = [f for f in uniq if f.get("error")]
empty = [f for f in uniq if not f.get("error") and not f.get("entries")]
okf = [f for f in uniq if f.get("entries")]
print(f"unique feeds: {len(uniq)} | with entries: {len(okf)} | HTTP/network error: {len(err)} | fetched but 0 entries: {len(empty)}")
print("errors:", Counter(f["error"].split(":")[0] for f in err))
for f in err: print("   ERR", f["name"], "|", f["error"][:70])
for f in empty: print("   EMPTY", f["name"], "|", f.get("http_status"), f.get("content_type", "")[:30], f.get("bozo_msg", "")[:60])
print("bozo (malformed) but has entries:", [f["name"] for f in okf if f["bozo"]])

print("\n=== DATES ===")
ents = [(f["name"], e) for f in okf for e in f["entries"]]
print("entries:", len(ents))
nopub = sum(1 for _, e in ents if not e["published"])
noany = sum(1 for _, e in ents if not e["published"] and not e["updated"])
upd_diff = sum(1 for _, e in ents if e["published"] and e["updated"] and e["published"] != e["updated"])
print(f"no published date: {nopub} | no date at all: {noany} | updated != published: {upd_diff}")
future = [(n, e["published"]) for n, e in ents if e["published"] and datetime.fromisoformat(e["published"]) > now + timedelta(hours=1)]
print("future-dated:", len(future), future[:5])
feeds_nodate = [f["name"] for f in okf if all(not e["published"] and not e["updated"] for e in f["entries"])]
print("feeds with no dates on any entry:", feeds_nodate)
tz_raw = Counter()
for _, e in ents:
    r = e["published_raw"]
    if not r: tz_raw["(none)"] += 1
    elif re.search(r"(GMT|UTC|Z|\+0000|\+00:00)\s*$", r): tz_raw["UTC"] += 1
    elif re.search(r"[+-]\d{2}:?\d{2}\s*$", r): tz_raw["offset"] += 1
    elif re.search(r"\b[A-Z]{3}\s*$", r): tz_raw["named tz (EST/PDT..)"] += 1
    else: tz_raw["no tz/other"] += 1
print("raw date timezone styles:", dict(tz_raw))

print("\n=== PUBLISHING RATE (per feed, last 30 days) ===")
rates = {}
for f in okf:
    ds = [datetime.fromisoformat(e["published"] or e["updated"]) for e in f["entries"] if e["published"] or e["updated"]]
    last = max(ds) if ds else None
    n30 = sum(1 for d in ds if now - d <= timedelta(days=30))
    n1 = sum(1 for d in ds if now - d <= timedelta(hours=24))
    span = (max(ds) - min(ds)).days if len(ds) > 1 else None
    rates[f["name"]] = dict(n_entries=len(f["entries"]), last=last, n30=n30, n24h=n1, span_days=span)
buckets = Counter()
for r in rates.values():
    if r["last"] is None: buckets["no dates"] += 1
    else:
        age = (now - r["last"]).days
        buckets["posted <=1d" if age <= 1 else "<=7d" if age <= 7 else "<=30d" if age <= 30 else "<=180d" if age <= 180 else "<=365d" if age <= 365 else ">1y (stale)"] += 1
print("most recent post age:", dict(buckets))
print("total posts last 24h:", sum(r["n24h"] for r in rates.values()), "| last 7d:",
      sum(1 for _, e in ents if (e["published"] or e["updated"]) and now - datetime.fromisoformat(e["published"] or e["updated"]) <= timedelta(days=7)),
      "| last 30d:", sum(r["n30"] for r in rates.values()))
top = sorted(rates.items(), key=lambda kv: -kv[1]["n30"])[:12]
print("busiest (posts in 30d):", [(k, v["n30"]) for k, v in top])
print("entries per feed (window size) distribution:", Counter(min(r["n_entries"] // 10 * 10, 100) for r in rates.values()))
stale = sorted([(k, v["last"].date().isoformat()) for k, v in rates.items() if v["last"] and (now - v["last"]).days > 365], key=lambda x: x[1])
print("stale >1y:", len(stale), stale)

print("\n=== LINK TARGETS ===")
dom_match = Counter(); kinds = Counter(); hosts = Counter()
for f in okf:
    fh = urlparse(f["feed_url"]).hostname or ""
    for e in f["entries"]:
        u = e["link"]; p = urlparse(u); h = (p.hostname or "")
        hosts[h] += 1
        base = lambda x: ".".join(x.split(".")[-2:])
        dom_match["same site" if base(h) == base(fh) else "other site"] += 1
        path = p.path.lower()
        kinds["pdf" if path.endswith(".pdf") else "medium" if "medium.com" in h else "feedburner/proxy" if "feedproxy" in h or "feedburner" in h else "html"] += 1
print("link vs feed domain:", dict(dom_match)); print("link kinds:", dict(kinds))
other = Counter()
for f in okf:
    fh = urlparse(f["feed_url"]).hostname or ""
    for e in f["entries"]:
        h = urlparse(e["link"]).hostname or ""
        if ".".join(h.split(".")[-2:]) != ".".join(fh.split(".")[-2:]): other[(f["name"], h)] += 1
print("off-site links (feed, host):", other.most_common(15))
full = sum(1 for _, e in ents if e["content_len"] > 2000)
summ_len = sorted(len(re.sub(r"<[^>]+>", "", e["summary"])) for _, e in ents)
print(f"entries carrying full text in feed (content >2k chars): {full} ({full*100//len(ents)}%) | median summary chars: {summ_len[len(summ_len)//2]}")
full_feeds = [f["name"] for f in okf if sum(1 for e in f["entries"] if e["content_len"] > 2000) > len(f["entries"]) / 2]
print("feeds giving full text for most entries:", len(full_feeds))

print("\n=== WHAT THE APP OUTPUTS ===")
print("app articles:", len(app), "| feeds represented:", len({a['feed_title'] for a in app}))
ages = [now - datetime.fromisoformat(a["published_eastern"]) for a in app if a["published_eastern"]]
nod = sum(1 for a in app if not a["published_eastern"])
print("no date:", nod, "| age buckets:", Counter("<=1d" if a <= timedelta(days=1) else "<=7d" if a <= timedelta(days=7) else "<=30d" if a <= timedelta(days=30) else "<=1y" if a <= timedelta(days=365) else ">1y" for a in ages))
print("feeds w/ entries but 0 in app (all filtered out):", len({f["name"] for f in okf} - {a["feed_title"] for a in app}))
# filter effect over all entries
KW = ["ransomware","malware","apt","phishing","cve","zero-day","vulnerability","breach","exploit","microsoft","google","aws","cloud","linux","windows","macos","campaign","social engineering"]
def clean(t): return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", t or ""))
passed = 0; hitby = Counter(); apt_sub = 0
for _, e in ents:
    t = (e["title"] + " " + clean(e["summary"])).lower()
    hits = [k for k in KW if k in t]
    if hits:
        passed += 1
        hitby[hits[0] if len(hits) == 1 else "multiple"] += 1
        if hits == ["apt"] and not re.search(r"\bapt\b|\bapt\d", t): apt_sub += 1
print(f"keyword filter passes {passed}/{len(ents)} entries; single-keyword hits: {dict(hitby.most_common(10))}")
print("passed ONLY because 'apt' matched inside another word (adapt, chapter, capture...):", apt_sub)

print("\n=== DUPLICATES (same day, app output + 7d raw) ===")
def norm_url(u):
    p = urlparse(u); return (p.hostname or "").replace("www.", "") + p.path.rstrip("/")
def toks(t): return set(re.findall(r"[a-z0-9]{3,}", t.lower())) - {"the","and","for","with","new","how","from","your","you","are","that","this"}
week = [(n, e) for n, e in ents if (e["published"] or e["updated"]) and now - datetime.fromisoformat(e["published"] or e["updated"]) <= timedelta(days=7)]
urlc = Counter(norm_url(e["link"]) for _, e in week)
print("7d entries:", len(week), "| exact same URL appearing >1:", sum(c - 1 for c in urlc.values() if c > 1))
titc = Counter(e["title"].strip().lower() for _, e in week)
print("exact same title >1:", sum(c - 1 for c in titc.values() if c > 1))
pairs = []
W = [(n, e, toks(e["title"])) for n, e in week]
for i in range(len(W)):
    for j in range(i + 1, len(W)):
        a, b = W[i][2], W[j][2]
        if W[i][0] != W[j][0] and a and b:
            jac = len(a & b) / len(a | b)
            if jac >= 0.5: pairs.append((round(jac, 2), W[i][0], W[i][1]["title"][:70], W[j][0], W[j][1]["title"][:70]))
print("near-duplicate title pairs across different feeds (Jaccard>=0.5):", len(pairs))
for p in sorted(pairs, reverse=True)[:12]: print("  ", p)
# CVE co-mentions across feeds
cves = defaultdict(set)
for n, e in week:
    for c in set(re.findall(r"CVE-\d{4}-\d{4,7}", e["title"] + " " + e["summary"] + " " + e["content"], re.I)):
        cves[c.upper()].add(n)
multi = {c: s for c, s in cves.items() if len(s) > 1}
print(f"CVE IDs in 7d entries: {len(cves)} | mentioned by >1 feed: {len(multi)}")
for c, s in sorted(multi.items(), key=lambda kv: -len(kv[1]))[:10]: print("  ", c, len(s), sorted(s)[:5])

# save sample candidates for article fetching
json.dump([{"feed": a["feed_title"], "link": a["link"], "title": a["title"], "published": a["published_eastern"]} for a in app],
          open(sys.argv[3], "w"), indent=1)
json.dump({k: dict(v, last=v["last"].isoformat() if v["last"] else None) for k, v in rates.items()}, open(sys.argv[4], "w"), indent=1)
