"""Case 1 IoC extractor: hashes (MD5, SHA-1, SHA-256), IPv4 addresses and domains.

Rules only, no model. Each candidate is found with a pattern that tolerates
defanging, then filtered:
  - domains: the ending must be a real top-level domain; file names, URL paths
    and code names are dropped; legitimate services (allowlist and the most
    popular domains) are dropped; in an article that defangs its indicators, a
    plain domain is kept only when nearby words call it attacker infrastructure
    (in any article, defanged or not);
  - IPv4: public addresses only; provider ranges, version numbers, ends of
    address ranges and HTTP Host headers are dropped;
  - hashes: a table's column header and row label decide first; otherwise the
    words just before the value (commit, key, revision, ...) mark it as
    something other than a file hash. Rows about known public tools are dropped.

Usage: extract(text) -> list of dicts with value, type, context, defanged.
"""
from __future__ import annotations

import ipaddress
import os
import re

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def _load_list(name: str, required: bool = True) -> set[str]:
    path = os.path.join(DATA, name)
    if not required and not os.path.exists(path):
        return set()
    out = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip().lower()
            if line:
                out.add(line)
    return out


TLDS = _load_list("tlds.txt")
# Legitimate services: the domain and all its subdomains are dropped.
ALLOW = _load_list("allowlist_domains.txt")
# Most popular domains (Tranco top 200k, from `python -m case1.lists`); treated like ALLOW.
POPULAR = _load_list("popular_domains.txt", required=False)
# Shared services where a subdomain belongs to one user (tunnels, hosting):
# the bare domain is dropped, an attacker's own subdomain is kept.
SHARED = _load_list("shared_services.txt") | _load_list("public_suffix_private.txt", required=False)
ALLOW_NETS = [ipaddress.ip_network(n) for n in _load_list("allowlist_ips.txt")]

# Real TLDs that are also file extensions or code words. Values ending in one
# of these are kept only if they were defanged.
AMBIGUOUS_TLDS = {"py", "sh", "zip", "md", "so", "rs", "pl", "mov", "ps", "name", "pub", "data",
                  "stream", "directory", "target", "io", "in", "is", "it", "me", "to", "at",
                  "as", "cc", "ws", "sx", "ai", "dev", "run", "app", "map", "new", "next", "save"}
# Public tools whose unmodified files are not IoCs even when an attacker drops them.
KNOWN_TOOLS = re.compile(r"\bxmrig\b|\bsrbminer|\blyrebird\b|\bnssm\b|\bpsexec\b|\b7-?zip\b|\brclone\b", re.I)

SEP = r"(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\])"
DEFANG_MARK = re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|hxxp|\[:\]|\[://\]|\[s:\]", re.I)

HASH_RX = {
    "md5": re.compile(r"(?<![0-9A-Za-z_:/-])[a-fA-F0-9]{32}(?![0-9A-Za-z_])"),
    "sha1": re.compile(r"(?<![0-9A-Za-z_:/-])[a-fA-F0-9]{40}(?![0-9A-Za-z_])"),
    "sha256": re.compile(r"(?<![0-9A-Za-z_:/-])[a-fA-F0-9]{64}(?![0-9A-Za-z_])"),
}
OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV4_RX = re.compile(rf"(?<![\d.\w])(?:{OCTET}{SEP}){{3}}{OCTET}(?![\d\w]|{SEP}\d|/\d)")
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
# Not preceded by a word character, "@", ".", "-", "]" or a single "/" (a URL path).
DOMAIN_RX = re.compile(
    rf"(?<![\w@.\-\]])(?<!(?<!/)/)(?:{LABEL}{SEP})+[a-z]{{2,24}}(?![\w-]|{SEP}[a-z0-9])", re.I)

HASH_NAME = re.compile(r"sha-?256|sha-?1\b|\bmd5|\bhash|\bsample", re.I)
NOT_FILE_HASH = re.compile(
    r"commit|\bblob\b|\btree\b|\bgit\b|\brevision|\brev\b|(?:\b|_)keys?\b|\bhmac|\bxor\b|\bmask|\baes\b|"
    r"\bsecret|\bdigest|\bdocker|\bimage\b|fingerprint|\bspki\b|\bsalt\b|\biv\b|\bnonce|\btoken\b|"
    r"\buuid|\bguid|fromhex|\bconstant|\btxt record|import hash|\bimphash|\bapi[- ]key|\bcampaign id|\bpassword", re.I)
# Values the article itself marks as harmless.
BENIGN = re.compile(r"\((?:benign|clean|legitimate|known[- ]good)\)|\bbenign\b", re.I)
# PE section table row: ".text   223,232   <sha256>" or "+ 0x14e400  6,861,135  <sha256>" (overlay).
SECTION_ROW = re.compile(r"^\s*(?:\.\w+|_\w+|\+\s*0x[0-9a-f]+)\s+[\d,]+\s+$", re.I)
SEARCH_CMD = re.compile(r"^\s*(?:\$\s*)?(?:grep|egrep|rg|findstr|select-string)\b", re.I)
VERSION_BEFORE = re.compile(r"(?:[≤≥<>~=vV]\s?|\bversions?\s+|\bver\.?\s*|\d+\.\d+(?:\.\d+)*\s*[–-]\s*)$")
RANGE_NEAR = re.compile(rf"^[ \t]*(?:[–-]|to)[ \t]*(?:{OCTET}{SEP}){{3}}{OCTET}")
RANGE_BEFORE = re.compile(
    rf"(?:{OCTET}{SEP}){{3}}{OCTET}[ \t]*(?:[–-]|to)[ \t]*$|[\"'](?:lte?|gte?|from|to|start|end)[\"']\s*:\s*[\"']?$", re.I)
ATTACKER_WORDS = re.compile(
    r"domain|\bc2\b|command[- ]and[- ]control|\bexfil|\bserver|beacon|lookalike|look-alike|typosquat|"
    r"malicious|attacker|send[s]? .{0,40}\bto\b|\bblock\b", re.I)


# Stronger cue, needed for a plain value with an ambiguous ending: one of these
# words right before it ("lookalike domain www.x.dev", "Block x.dev").
STRONG_WORDS = re.compile(
    r"(?:\bdomains?|\bc2|lookalike|look-alike|typosquat\w*|exfiltration|\bblock|\bcall to)\s+(?:\S+\s+)?$", re.I)


def _norm(v: str) -> str:
    return re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", ".", v, flags=re.I).lower()


def _line_bounds(text: str, i: int) -> tuple[int, int]:
    a = text.rfind("\n", 0, i) + 1
    b = text.find("\n", i)
    return a, (len(text) if b < 0 else b)


def _line(text: str, i: int) -> str:
    a, b = _line_bounds(text, i)
    line = text[a:b].strip()
    if len(line) > 300:
        j = i - a
        line = line[max(0, j - 140): j + 160]
    return line


def _cells(line: str) -> list[str]:
    s = line.strip()
    return [c.strip() for c in s.strip("|").split("|")] if s.startswith("|") else []


def _table_context(text: str, i: int) -> tuple[str, str] | None:
    """For a value inside a Markdown-style table, return (column header, row label)."""
    a, b = _line_bounds(text, i)
    line = text[a:b]
    if not line.lstrip().startswith("|"):
        return None
    col = line[: i - a].count("|") - 1
    # Walk up to the header row (the row above a |---| separator) and remember
    # the nearest non-empty first cell (merged-cell row labels).
    rows = [line]
    pos = a
    while pos > 0:
        pa = text.rfind("\n", 0, pos - 1) + 1
        prev = text[pa: pos - 1]
        if not prev.lstrip().startswith("|"):
            break
        rows.append(prev)
        pos = pa
    header, label = "", ""
    for r in rows:
        cells = _cells(r)
        if not label and cells and cells[0] and not re.fullmatch(r"[-: ]+", cells[0]):
            label = cells[0]
    for k in range(len(rows) - 1):
        if re.fullmatch(r"\s*\|?[\s|:-]+\|?\s*", rows[k]) and "-" in rows[k]:
            cells = _cells(rows[k + 1])
            header = cells[col] if 0 <= col < len(cells) else ""
            break
    return header, label


def _registrable_match(domain: str, names: set[str]) -> str | None:
    parts = domain.split(".")
    for k in range(len(parts) - 1):
        cand = ".".join(parts[k:])
        if cand in names:
            return cand
    return None


def _in_defanged_url(text: str, start: int) -> bool:
    """True if the value sits inside a URL whose scheme is defanged (hxxp...)."""
    a = max(text.rfind(" ", 0, start), text.rfind("\n", 0, start), text.rfind("|", 0, start),
            text.rfind("'", 0, start), text.rfind('"', 0, start)) + 1
    return bool(re.match(r"\s*h(?:xx|XX)ps?(?:\[:\]|:|\[://\]|\[s:\])", text[a:start]))


def _domain_ok(value, defanged, text, start, end, bad_parents=frozenset()) -> bool:
    labels = value.split(".")
    tld = labels[-1]
    if tld not in TLDS:
        return False
    a, _ = _line_bounds(text, start)
    attacker_words = bool(ATTACKER_WORDS.search(text[max(a, start - 60): start]))
    # A plain subdomain of a domain the article defangs ("Host: api.bad.com" when
    # "bad[.]com" is listed) is treated like a defanged value.
    if not defanged and any(value.endswith("." + p) for p in bad_parents):
        defanged = True
    if tld in AMBIGUOUS_TLDS and not defanged and not STRONG_WORDS.search(text[max(a, start - 60): start]):
        return False
    if any(l.isdigit() for l in labels[1:-1]) and not defanged:  # "litellm-1.107.0.data"
        return False
    if _registrable_match(value, ALLOW):  # explicit allowlist wins over everything
        return False
    shared = _registrable_match(value, SHARED)
    if shared:
        return value not in (shared, "www." + shared) and not BENIGN.search(_line(text, start))
    if _registrable_match(value, POPULAR):
        return False
    if text[end:end + 1] == "(":  # code: "document.cookie(" / "obj.method("
        return False
    if BENIGN.search(_line(text, start)):
        return False
    # A plain (not defanged) domain needs attacker wording nearby. Without it,
    # plain domains are mostly references, vendors and code (tested on a live run).
    if not defanged and not attacker_words:
        return False
    return True


def _global_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _ip_ok(value, defanged, article_defangs_ips, text, start, end) -> bool:
    ip = ipaddress.ip_address(value)
    if not ip.is_global or any(ip in n for n in ALLOW_NETS):
        return False
    before = text[max(0, start - 30): start]
    after = text[end: end + 30]
    if value.endswith(".0") or RANGE_NEAR.match(after) or RANGE_BEFORE.search(before):
        return False  # network address or one end of a range
    if VERSION_BEFORE.search(before) and not defanged:
        return False
    if BENIGN.search(_line(text, start)):
        return False
    if re.search(r"\bhost:\s*$", before, re.I):  # HTTP Host header: the target, not the attacker
        return False
    if article_defangs_ips and not defanged:
        return False
    return True


def _prev_label(text: str, a: int) -> str:
    """For a value alone on its line, the nearest earlier line that is not just a value."""
    pos = a
    while pos > 0:
        pa = text.rfind("\n", 0, pos - 1) + 1
        prev = text[pa: pos - 1].strip()
        if prev and not re.fullmatch(r"[0-9a-fA-F]{32,64}|[\w.\[\]-]+", prev):
            return prev
        pos = pa
    return ""


def _hash_ok(text: str, start: int, end: int) -> bool:
    line = _line(text, start)
    value = text[start:end]
    if len(set(value.lower())) <= 4:
        return False  # placeholder such as 000...0
    if SEARCH_CMD.search(line) or BENIGN.search(line):
        return False  # search-command constants; values the article marks as benign
    a0, _ = _line_bounds(text, start)
    if SECTION_ROW.match(text[a0:start]):
        return False  # PE section hash, not a file hash
    table = _table_context(text, start)
    if table:
        header, label = table
        row = text[_line_bounds(text, start)[0]: _line_bounds(text, start)[1]]
        if KNOWN_TOOLS.search(row):
            return False
        for part in (header, label):
            if NOT_FILE_HASH.search(part) and not re.search(r"\bsha-?256\b.*\bas in git\b", part, re.I):
                return False
        if HASH_NAME.search(header) or HASH_NAME.search(label):
            return True
    a, b = _line_bounds(text, start)
    if text[a:b].strip() == value:
        # Bare value on its own line: the label above it decides ("SHA256 hashes:" vs "... with that key reveals:").
        label = _prev_label(text, a)
        if NOT_FILE_HASH.search(label[-80:]):
            return False
    before = text[max(a, start - 60): start]
    if NOT_FILE_HASH.search(before) or re.search(r"[\w-]=['\"]?$", before) and not HASH_NAME.search(before[-12:]):
        return False
    if re.search(r"github\.com/\S+\s+at\s+$", before):
        return False
    return True


HASH_WORD = re.compile(r"\b(?:md5|sha-?1|sha-?256|fingerprint|hash(?:es)?)\b", re.I)


def extract(text: str, near_misses: bool = False) -> list[dict]:
    """Return focus-type IoCs found in article text, one per (type, value).

    With near_misses=True, also return values the rules rejected but that look
    deliberate (the article defanged them, or a hash sits on a line naming a hash
    type), marked "rule": "rejected", for the model review step (review.py)."""
    out: dict[tuple[str, str], dict] = {}
    article_defangs_ips = bool(re.search(r"\d\[\.\]\d", text))

    def add(typ, value, start, defanged, rule="kept"):
        key = (typ, value)
        if key in out and out[key]["rule"] == "kept":
            return
        if key in out and rule == "rejected":
            return
        out[key] = {"value": value, "type": typ, "defanged": defanged,
                    "context": _line(text, start), "rule": rule}

    for typ in ("sha256", "sha1", "md5"):
        for m in HASH_RX[typ].finditer(text):
            if _hash_ok(text, m.start(), m.end()):
                add(typ, m.group().lower(), m.start(), False)
            elif near_misses and HASH_WORD.search(_line(text, m.start())) and len(set(m.group().lower())) > 4:
                add(typ, m.group().lower(), m.start(), False, "rejected")

    ip_spans = []
    for m in IPV4_RX.finditer(text):
        raw = m.group()
        defanged = bool(DEFANG_MARK.search(raw)) or _in_defanged_url(text, m.start())
        ip_spans.append((m.start(), m.end()))
        value = _norm(raw)
        if _ip_ok(value, defanged, article_defangs_ips, text, m.start(), m.end()):
            add("ipv4", value, m.start(), defanged)
        elif near_misses and defanged and _global_ip(value):
            add("ipv4", value, m.start(), defanged, "rejected")

    found = []
    for m in DOMAIN_RX.finditer(text):
        if any(a <= m.start() < b for a, b in ip_spans):
            continue
        raw = m.group()
        defanged = bool(DEFANG_MARK.search(raw)) or _in_defanged_url(text, m.start())
        found.append((m, _norm(raw), defanged))
    bad_parents = frozenset(v for _, v, d in found if d)
    for m, value, defanged in found:
        if _domain_ok(value, defanged, text, m.start(), m.end(), bad_parents):
            add("domain", value, m.start(), defanged)
        elif near_misses and defanged and value.rsplit(".", 1)[-1] in TLDS:
            add("domain", value, m.start(), defanged, "rejected")

    found_all = list(out.values())
    return found_all if near_misses else [r for r in found_all if r["rule"] == "kept"]
