"""Article ledger: a SQLite record of every article the collector has seen.

Decision Log 2026-12-07: raw HTML is deleted after processing; this record is
kept so a post already used is recognised and skipped. Decision Log
2026-12-08: Case 1 stores what story grouping (Case 3) will need: normalized
URL, content hash, source, publish date, cleaned text, extracted IoCs, and an
empty story ID.
"""
from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
DEFAULT_DB = os.path.join(DATA, "case1.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS articles (
    url_norm      TEXT PRIMARY KEY,   -- normalized link, the dedup key
    url           TEXT NOT NULL,      -- link as given by the feed
    final_url     TEXT,               -- after redirects
    source        TEXT,               -- feed title
    title         TEXT,
    published     TEXT,               -- ISO date from the feed
    first_seen    TEXT NOT NULL,      -- when the collector first saw the link
    fetched_at    TEXT,
    fetch_status  TEXT NOT NULL DEFAULT 'new',  -- new | ok | failed | empty
    http_status   INTEGER,
    error         TEXT,
    attempts      INTEGER NOT NULL DEFAULT 0,
    content_hash  TEXT,               -- SHA-256 of the cleaned text
    text_path     TEXT,               -- cleaned text, relative to data/
    words         INTEGER,
    hidden_emails INTEGER,            -- values decoded from Cloudflare email protection
    text_source   TEXT,               -- feed (full text carried in the feed) | page (fetched)
    processed_at  TEXT,               -- when IoCs were extracted
    story_id      TEXT                -- filled by story grouping (Case 3)
);
CREATE INDEX IF NOT EXISTS articles_hash ON articles(content_hash);
CREATE TABLE IF NOT EXISTS iocs (
    url_norm  TEXT NOT NULL REFERENCES articles(url_norm),
    type      TEXT NOT NULL,
    value     TEXT NOT NULL,
    defanged  INTEGER,
    context   TEXT,
    PRIMARY KEY (url_norm, type, value)
);
CREATE INDEX IF NOT EXISTS iocs_value ON iocs(value);
"""

TRACKING_PARAMS = ("utm_", "fbclid", "gclid", "mc_cid", "mc_eid", "ref", "source")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_url(url: str) -> str:
    """Lowercase scheme and host, drop fragment, tracking parameters and trailing slash."""
    p = urlsplit(url.strip())
    query = urlencode([(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
                       if not k.lower().startswith(TRACKING_PARAMS)])
    host = (p.hostname or "").lower()
    if p.port and not ((p.scheme == "http" and p.port == 80) or (p.scheme == "https" and p.port == 443)):
        host += f":{p.port}"
    path = p.path.rstrip("/") or "/"
    return urlunsplit(("https" if p.scheme in ("http", "https") else p.scheme.lower(), host, path, query, ""))


class Ledger:
    def __init__(self, path: str = DEFAULT_DB):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(articles)")}
        if "text_source" not in cols:  # ledgers created before this column existed
            self.db.execute("ALTER TABLE articles ADD COLUMN text_source TEXT")

    def close(self) -> None:
        self.db.close()

    def add_link(self, url: str, source: str, title: str, published: str | None) -> tuple[str, bool]:
        """Record a link; return (url_norm, is_new)."""
        key = normalize_url(url)
        cur = self.db.execute(
            "INSERT OR IGNORE INTO articles (url_norm, url, source, title, published, first_seen) VALUES (?,?,?,?,?,?)",
            (key, url, source, title, published, now()))
        self.db.commit()
        return key, cur.rowcount == 1

    def to_fetch(self, max_attempts: int = 3) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT * FROM articles WHERE fetch_status IN ('new','failed') AND attempts < ? ORDER BY published DESC",
            (max_attempts,)).fetchall()

    def seen_hash(self, content_hash: str, url_norm: str) -> str | None:
        """Another article with the same text (same post under a different link)."""
        row = self.db.execute("SELECT url_norm FROM articles WHERE content_hash=? AND url_norm<>?",
                              (content_hash, url_norm)).fetchone()
        return row["url_norm"] if row else None

    def record_fetch(self, url_norm: str, **fields) -> None:
        fields.setdefault("fetched_at", now())
        cols = ", ".join(f"{k}=?" for k in fields)
        self.db.execute(f"UPDATE articles SET {cols}, attempts=attempts+1 WHERE url_norm=?",
                        (*fields.values(), url_norm))
        self.db.commit()

    def record_iocs(self, url_norm: str, iocs: list[dict]) -> None:
        self.db.execute("DELETE FROM iocs WHERE url_norm=?", (url_norm,))
        self.db.executemany(
            "INSERT INTO iocs (url_norm, type, value, defanged, context) VALUES (?,?,?,?,?)",
            [(url_norm, i["type"], i["value"], int(i.get("defanged", False)), i.get("context")) for i in iocs])
        self.db.execute("UPDATE articles SET processed_at=? WHERE url_norm=?", (now(), url_norm))
        self.db.commit()
