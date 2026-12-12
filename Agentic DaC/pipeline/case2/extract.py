"""Case 2 extractor, code-only part: ATT&CK technique IDs stated in an article.

This is the free half of the Case 2 method. It reads technique IDs the article
writes itself (tables, lists, YARA tags), maps revoked IDs to their v20.1
replacements, drops IDs that don't exist, and keeps the line each ID appears
on as the evidence quote. Behaviors described only in prose need the model
step, which isn't built yet.

    from case2.extract import extract
    for b in extract(text):
        print(b["technique"], b["name"], b["quotes"][0])
"""
from __future__ import annotations

import re

from .attack import TECH, norm, resolve

# T1234, T1234.001, and the YARA-tag form T1234_001. Not part of a longer token.
ID = re.compile(r"(?<![A-Za-z0-9])T(\d{4})(?:[._](\d{3}))?(?!\d)(?![._]\d)")
# Shorthand after an ID: "T1059.006 / .001 / .003" means T1059.006, T1059.001, T1059.003.
MORE = re.compile(r"\s*/\s*\.(\d{3})(?![\d])")
MAX_QUOTE = 300
MAX_QUOTES = 3


def _quote(line: str, start: int, end: int) -> str:
    """The line the ID is on, trimmed to a window around it when the line is long."""
    line_s = line.strip()
    if len(line_s) <= MAX_QUOTE:
        return line_s
    lo = max(0, start - MAX_QUOTE // 2)
    return line[lo:lo + MAX_QUOTE].strip()


def stated_ids(text: str):
    """Yield (stated_id, line, start, end) for every technique ID written in the text."""
    for line in text.splitlines():
        for m in ID.finditer(line):
            base = f"T{m.group(1)}"
            yield (f"{base}.{m.group(2)}" if m.group(2) else base), line, m.start(), m.end()
            pos = m.end()
            while (more := MORE.match(line, pos)):
                yield f"{base}.{more.group(1)}", line, m.start(), more.end()
                pos = more.end()


def extract(text: str, with_rejected: bool = False):
    """Return one record per technique stated in the text.

    Each record: technique, name, tactics, confidence ("high"), method ("stated"),
    stated_as (the IDs as written, when different), and up to three quotes.
    With with_rejected=True, also return the stated IDs that don't exist in v20.1.
    """
    found: dict[str, dict] = {}
    rejected: set[str] = set()
    for sid, line, start, end in stated_ids(text):
        tid = resolve(sid)
        if tid is None:
            rejected.add(sid)
            continue
        rec = found.setdefault(tid, {
            "technique": tid, "name": TECH[tid]["name"], "tactics": TECH[tid]["tactics"],
            "confidence": "high", "method": "stated", "stated_as": set(), "quotes": [],
        })
        if sid != tid:
            rec["stated_as"].add(sid)
        q = _quote(line, start, end)
        if q not in rec["quotes"] and len(rec["quotes"]) < MAX_QUOTES:
            rec["quotes"].append(q)
    out = []
    for rec in found.values():
        rec["stated_as"] = sorted(rec["stated_as"])
        out.append(rec)
    out.sort(key=lambda r: r["technique"])
    return (out, sorted(rejected)) if with_rejected else out


def quotes_ok(text: str, record: dict) -> bool:
    """True if the record has at least one quote and every quote appears in the text."""
    body = norm(text)
    return bool(record.get("quotes")) and all(norm(q) in body for q in record["quotes"])
