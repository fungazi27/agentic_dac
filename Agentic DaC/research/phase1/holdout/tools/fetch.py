"""Fetch the held-out candidate articles into articles/ (text and raw HTML, local only).
Uses the pipeline collector's own page handling (Cloudflare email decoding and
trafilatura settings), so labels are written against the text the extractor sees.
Run from the holdout/ folder: ../../../pipeline/.venv/bin/python tools/fetch.py
It prints only size and title: no indicator counts, so selection stays blind."""
import hashlib, json, os, sys, time
from urllib.parse import urlparse
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.normpath(os.path.join(ROOT, "..", "..", "..", "pipeline")))
from case1.collect import Fetcher, unhide_emails, page_text
import trafilatura
os.chdir(ROOT)
rows, f = [], Fetcher()
for ln in open("tools/cands.txt").read().split("\n"):
    if not ln.strip(): continue
    src, url = ln.split("|", 1)
    row = {"source": src, "url": url, "key": hashlib.sha1(url.encode()).hexdigest()[:10]}
    try:
        status, final, html = f.get(url)
    except Exception as e:
        row["status"] = str(e)[:80]; rows.append(row); print("FAILED", src, url, row["status"]); continue
    open(f"articles/html/{row['key']}.html", "w").write(html)
    html, hidden = unhide_emails(html)
    meta = trafilatura.extract_metadata(html)
    text = page_text(html)
    open(f"articles/text/{row['key']}.txt", "w").write(text)
    row.update(status=status, final_url=final, hidden_emails=hidden, words=len(text.split()),
               title=(meta.title if meta else "") or "", date=(meta.date if meta else "") or "")
    rows.append(row)
    print(f"{row['key']} {src[:12]:12} {row['words']:6}w {row['date'][:10]} {row['title'][:70]}", flush=True)
json.dump(rows, open("tools/fetched.json", "w"), indent=1)
