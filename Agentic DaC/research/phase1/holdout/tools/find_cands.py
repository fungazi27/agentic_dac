"""List recent posts from threat-reporting feeds that are not in the v1 test set.
Run from the holdout/ folder: python tools/find_cands.py > tools/feed_posts.txt"""
import feedparser, calendar, time, sys
FEEDS = {
 # Sources the extractor rules have not seen
 "Unit 42": "https://unit42.paloaltonetworks.com/feed/",
 "Securelist": "https://securelist.com/feed/",
 "ESET WeLiveSecurity": "https://www.welivesecurity.com/en/rss/feed/",
 "Sekoia": "https://blog.sekoia.io/feed/",
 "The DFIR Report": "https://thedfirreport.com/feed/",
 "Huntress": "https://www.huntress.com/blog/rss.xml",
 "Check Point Research": "https://research.checkpoint.com/feed/",
 "SentinelOne Labs": "https://www.sentinelone.com/labs/feed/",
 "Socket": "https://socket.dev/api/blog/feed.atom",
 "Aikido": "https://www.aikido.dev/blog/rss.xml",
 # v1 shortlist sources (new articles only)
 "Elastic Security Labs": "https://www.elastic.co/security-labs/rss/feed.xml",
 "Microsoft Security": "https://www.microsoft.com/en-us/security/blog/feed/",
 "Step Security": "https://www.stepsecurity.io/blog/rss.xml",
 "Talos Intelligence": "https://blog.talosintelligence.com/rss/",
 "ISC SANS": "https://isc.sans.edu/rssfeed_full.xml",
 "NVISO Labs": "https://blog.nviso.eu/feed/",
}
seen = {l.split("|",1)[1].strip() for l in open("../testset/tools/cands.txt") if "|" in l}
cut = time.time() - 75*86400
for src, url in FEEDS.items():
    try:
        d = feedparser.parse(url, agent="Mozilla/5.0")
    except Exception as exc:
        print(f"# {src}: failed {exc}", file=sys.stderr); continue
    n = 0
    for e in d.entries:
        t = e.get("published_parsed") or e.get("updated_parsed")
        ts = calendar.timegm(t) if t else 0
        link = e.get("link","").strip()
        if ts < cut or link in seen: continue
        n += 1
        print(f"{src}|{time.strftime('%Y-%m-%d', time.gmtime(ts))}|{link}|{e.get('title','')[:90]}")
    print(f"# {src}: {len(d.entries)} entries, {n} in window, status {d.get('status')}", file=sys.stderr)
