"""Case 1 collector: feed app output -> article text -> IoCs in the ledger.

    python -m case1.collect                  # all new links in the app's latest output
    python -m case1.collect --limit 10       # first 10 new links only
    python -m case1.collect --input other.json

Reads links from the feed app's latest_cyber_news.json. When the feed carried
the full article (the app's backend/output/latest_article_content.json) and it
is long enough, that text is used and the page is not fetched; otherwise the
page is fetched (Decision Log 2026-12-07). Raw HTML is never written to disk;
cleaned text is kept under data/text/ for story grouping later.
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
from .review import review
from .ledger import DATA, Ledger, normalize_url

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_INPUT = os.path.normpath(os.path.join(
    HERE, "..", "..", "sources", "cyber-intel-feed", "frontend", "public", "latest_cyber_news.json"))
DEFAULT_CONTENT = os.path.normpath(os.path.join(
    HERE, "..", "..", "sources", "cyber-intel-feed", "backend", "output", "latest_article_content.json"))
TEXT_DIR = os.path.join(DATA, "text")
# Feed text shorter than this is treated as a teaser and the page is fetched instead.
MIN_FEED_WORDS = 150
TEASER_END = re.compile(r"(continue reading|read more|read the full|the post .{0,200} appeared first on)\W*$", re.I)
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130 Safari/537.36"
PER_HOST_DELAY = 3.0
TIMEOUT = 30

# One CSS rule (selector{...}) or @media block, at the start of a string.
CSS_RULE = re.compile(r"\s*(?:@media[^{]*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}|[.#a-zA-Z][^{}\n]{0,300}?\{[^{}]*:[^{}]*\})")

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


def strip_css_prefix(text: str) -> str:
    """Drop CSS rules left at the start of the text (Malwarebytes feed items begin with them)."""
    for _ in range(500):
        m = CSS_RULE.match(text)
        if not m:
            break
        text = text[m.end():]
    return text.lstrip()


def page_text(html: str) -> str:
    # Same settings as the test set (research/phase1/testset/tools/fetch.py).
    text = trafilatura.extract(html, include_tables=True, favor_recall=True, include_links=False) or ""
    return strip_css_prefix(text)


def feed_text(content_html: str) -> str:
    """Text of the article HTML carried in the feed, or "" if it looks like a teaser."""
    html, _ = unhide_emails(content_html)
    text = page_text(f"<html><body><article>{html}</article></body></html>")
    if len(text.split()) < MIN_FEED_WORDS or TEASER_END.search(text[-300:]):
        return ""
    return text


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
    ap.add_argument("--content", default=DEFAULT_CONTENT, help="feed app's full-text file (optional)")
    ap.add_argument("--no-feed-text", action="store_true", help="always fetch the page")
    ap.add_argument("--model", action="store_true", help="add the model review step (review.py)")
    ap.add_argument("--limit", type=int, default=0, help="fetch at most N articles")
    ap.add_argument("--db", default=os.path.join(DATA, "case1.db"))
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    ledger = Ledger(args.db)
    articles = json.load(open(args.input, encoding="utf-8"))
    new = sum(ledger.add_link(a["link"], a.get("feed_title", ""), a.get("title", ""),
                              a.get("published_eastern"))[1] for a in articles)
    logging.info(f"{len(articles)} links in input, {new} new, {len(articles) - new} already in the ledger")

    content_by_link = {}
    if not args.no_feed_text and os.path.exists(args.content):
        for item in json.load(open(args.content, encoding="utf-8")).values():
            content_by_link[normalize_url(item["link"])] = item["content_html"]
    logging.info(f"feed full text available for {len(content_by_link)} links")

    todo = ledger.to_fetch()
    if args.limit:
        todo = todo[: args.limit]
    os.makedirs(TEXT_DIR, exist_ok=True)
    fetcher = Fetcher()
    stats = {"ok": 0, "from_feed": 0, "fetched": 0, "failed": 0, "empty": 0, "duplicate": 0, "iocs": 0}
    for row in todo:
        key = row["url_norm"]
        text = feed_text(content_by_link[key]) if key in content_by_link else ""
        if text:
            status, final_url, source = None, None, "feed"
            hidden = unhide_emails(content_by_link[key])[1]
        else:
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
            source = "page"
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
                            words=len(text.split()), hidden_emails=hidden, text_source=source)
        stats["from_feed" if source == "feed" else "fetched"] += 1
        dup = ledger.seen_hash(content_hash, key)
        if dup:
            stats["duplicate"] += 1
            logging.info(f"same text as {dup}: {row['url']}")
        iocs = review(text) if args.model else extract(text)
        ledger.record_iocs(key, iocs)
        stats["ok"] += 1
        stats["iocs"] += len(iocs)
        logging.info(f"{len(iocs):3} IoCs  {source:4}  {row['source'][:25]:25}  {row['title'][:60]}")

    logging.info("done: " + ", ".join(f"{k} {v}" for k, v in stats.items()))
    ledger.close()


if __name__ == "__main__":
    main()
