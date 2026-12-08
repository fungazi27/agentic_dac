"""Case 1 collector: feed app output -> article text -> IoCs in the ledger.

    python -m case1.collect                  # all new links in the app's latest output
    python -m case1.collect --limit 10       # first 10 new links only
    python -m case1.collect --input other.json

First-run design (Decision Log 2026-12-08): read links from the feed app's
latest_cyber_news.json and fetch every page. Raw HTML is never written to
disk; cleaned text is kept under data/text/ for story grouping later.
"""
from __future__ import annotations

import argparse
import hashlib
import html as htmlmod
import json
import logging
import os
import re
import time
import urllib.request
from urllib.parse import urlsplit

import trafilatura

from .extract import extract
from .ledger import DATA, Ledger

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_INPUT = os.path.normpath(os.path.join(
    HERE, "..", "..", "sources", "cyber-intel-feed", "frontend", "public", "latest_cyber_news.json"))
TEXT_DIR = os.path.join(DATA, "text")
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130 Safari/537.36"
PER_HOST_DELAY = 3.0
TIMEOUT = 30

CFEMAIL_TAG = re.compile(
    r"<(a|span)\b[^>]*\bdata-cfemail=\"([0-9a-fA-F]+)\"[^>]*>.*?</\1>", re.S)
CFEMAIL_HREF = re.compile(r"/cdn-cgi/l/email-protection#([0-9a-fA-F]+)")


def decode_cfemail(hexstr: str) -> str:
    """Cloudflare email protection: first byte is the XOR key for the rest."""
    data = bytes.fromhex(hexstr)
    return bytes(b ^ data[0] for b in data[1:]).decode("utf-8", "replace")


def unhide_emails(html: str) -> tuple[str, int]:
    """Replace Cloudflare-protected elements with the value they hide."""
    count = 0

    def repl(m):
        nonlocal count
        try:
            value = decode_cfemail(m.group(2))
        except ValueError:
            return m.group(0)
        count += 1
        return htmlmod.escape(value)

    html = CFEMAIL_TAG.sub(repl, html)
    html = CFEMAIL_HREF.sub(lambda m: "mailto:" + htmlmod.escape(decode_cfemail(m.group(1))), html)
    return html, count


def page_text(html: str) -> str:
    # Same settings as the test set (research/phase1/testset/tools/fetch.py).
    return trafilatura.extract(html, include_tables=True, favor_recall=True, include_links=False) or ""


class Fetcher:
    def __init__(self, delay: float = PER_HOST_DELAY):
        self.delay = delay
        self.last: dict[str, float] = {}

    def get(self, url: str) -> tuple[int, str, str]:
        host = urlsplit(url).hostname or ""
        wait = self.last.get(host, 0) + self.delay - time.time()
        if wait > 0:
            time.sleep(wait)
        self.last[host] = time.time()
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, r.geturl(), r.read().decode("utf-8", "replace")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default=DEFAULT_INPUT, help="feed app output (latest_cyber_news.json)")
    ap.add_argument("--limit", type=int, default=0, help="fetch at most N articles")
    ap.add_argument("--db", default=os.path.join(DATA, "case1.db"))
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    ledger = Ledger(args.db)
    articles = json.load(open(args.input, encoding="utf-8"))
    new = sum(ledger.add_link(a["link"], a.get("feed_title", ""), a.get("title", ""),
                              a.get("published_eastern"))[1] for a in articles)
    logging.info(f"{len(articles)} links in input, {new} new, {len(articles) - new} already in the ledger")

    todo = ledger.to_fetch()
    if args.limit:
        todo = todo[: args.limit]
    os.makedirs(TEXT_DIR, exist_ok=True)
    fetcher = Fetcher()
    stats = {"ok": 0, "failed": 0, "empty": 0, "duplicate": 0, "iocs": 0}
    for row in todo:
        key = row["url_norm"]
        try:
            status, final_url, html = fetcher.get(row["url"])
        except Exception as exc:  # network errors, HTTP errors, timeouts
            ledger.record_fetch(key, fetch_status="failed", error=str(exc)[:200],
                                http_status=getattr(exc, "code", None))
            stats["failed"] += 1
            logging.warning(f"failed {row['url']}: {str(exc)[:80]}")
            continue
        html, hidden = unhide_emails(html)
        text = page_text(html)
        del html  # raw HTML is not kept (Decision Log 2026-12-07)
        if not text.strip():
            ledger.record_fetch(key, fetch_status="empty", http_status=status, final_url=final_url)
            stats["empty"] += 1
            continue
        content_hash = hashlib.sha256(text.encode()).hexdigest()
        text_name = f"{content_hash[:16]}.txt"
        with open(os.path.join(TEXT_DIR, text_name), "w", encoding="utf-8") as f:
            f.write(text)
        ledger.record_fetch(key, fetch_status="ok", http_status=status, final_url=final_url, error=None,
                            content_hash=content_hash, text_path=f"text/{text_name}",
                            words=len(text.split()), hidden_emails=hidden)
        dup = ledger.seen_hash(content_hash, key)
        if dup:
            stats["duplicate"] += 1
            logging.info(f"same text as {dup}: {row['url']}")
        iocs = extract(text)
        ledger.record_iocs(key, iocs)
        stats["ok"] += 1
        stats["iocs"] += len(iocs)
        logging.info(f"{len(iocs):3} IoCs  {row['source'][:25]:25}  {row['title'][:70]}")

    logging.info("done: " + ", ".join(f"{k} {v}" for k, v in stats.items()))
    ledger.close()


if __name__ == "__main__":
    main()
