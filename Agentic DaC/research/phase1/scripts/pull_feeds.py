"""Phase 1: pull every feed in feeds.opml once and record raw facts per feed and per entry."""
import calendar, json, sys, time, urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import feedparser

OPML, OUT = sys.argv[1], sys.argv[2]
UA = "Mozilla/5.0 (X11; Linux x86_64) feed-research/0.1"

root = ET.parse(OPML).getroot()
outlines = [(o.attrib.get("text", "").strip(), o.attrib["xmlUrl"].strip())
            for o in root.findall(".//outline") if o.attrib.get("xmlUrl")]


def ts(t):
    return datetime.fromtimestamp(calendar.timegm(t), tz=timezone.utc).isoformat() if t else None


def pull(item):
    name, url = item
    rec = {"name": name, "feed_url": url}
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=25) as r:
            body = r.read()
            rec["http_status"] = r.status
            rec["final_url"] = r.geturl()
            rec["content_type"] = r.headers.get("Content-Type", "")
    except urllib.error.HTTPError as e:
        rec.update(http_status=e.code, error=f"HTTP {e.code}")
        return rec
    except Exception as e:
        rec.update(http_status=None, error=type(e).__name__ + ": " + str(e)[:120])
        return rec
    rec["seconds"] = round(time.time() - t0, 2)
    p = feedparser.parse(body)
    rec["bozo"] = bool(p.bozo)
    rec["bozo_msg"] = str(p.get("bozo_exception", ""))[:120] if p.bozo else ""
    rec["version"] = p.get("version", "")
    rec["site_link"] = p.feed.get("link", "")
    entries = []
    for e in p.entries:
        content = e.get("content") or []
        full = max((len(c.get("value", "")) for c in content), default=0)
        entries.append({
            "title": e.get("title", "").strip(),
            "link": e.get("link", "").strip(),
            "published": ts(e.get("published_parsed")),
            "updated": ts(e.get("updated_parsed")),
            "published_raw": e.get("published", ""),
            "summary": e.get("summary", ""),
            "content_len": full,
            "content": (content[0].get("value", "") if content else ""),
            "tags": [t.get("term", "") for t in e.get("tags", [])][:10],
        })
    rec["entries"] = entries
    return rec


with ThreadPoolExecutor(max_workers=10) as ex:
    results = list(ex.map(pull, outlines))

json.dump({"pulled_at": datetime.now(timezone.utc).isoformat(), "feeds": results},
          open(OUT, "w"), ensure_ascii=False)
ok = sum(1 for r in results if r.get("entries"))
print(f"{len(results)} outlines, {ok} returned entries, {sum(len(r.get('entries', [])) for r in results)} entries total")
