"""Model review step for Case 1.

The rules (extract.py) find candidates and decide most of them, but some calls
depend on the sentence: "public peers", "renamed legitimate Avast component",
"placeholder domain", an attacker's SharePoint tenant. This step sends the whole
article plus every candidate (values the rules kept and their near misses) to
Claude, which keeps or drops each one under the labeling rule.

Decisions are cached in data/review_cache/ by article text and candidate list,
so re-scoring or re-running the collector does not call the API again.

Credentials: the zero-argument client reads ANTHROPIC_API_KEY or an
`ant auth login` profile.
"""
from __future__ import annotations

import hashlib
import json
import os
import re

from .extract import extract

MODEL = "claude-opus-5-5"
HERE = os.path.dirname(os.path.abspath(__file__))
CACHE_DIR = os.path.join(HERE, "data", "review_cache")

SYSTEM = """You review indicators of compromise (IoCs) extracted from a threat-intelligence article.

Rule: keep a value only if the attacker controls or created it: malware and attacker-tool \
file hashes, attacker or compromised servers, domains, IPs, and attacker-made certificates \
(their fingerprints count). Hashes of tools the article lists as used in the intrusion count.

Drop a value when the article shows it is not attacker-controlled, for example:
- legitimate services, software, vendors, CDNs or platforms (but keep an attacker's own \
subdomain or tenant on a shared platform, such as attacker.sharepoint.com or a CDN \
hostname the attacker set up);
- public infrastructure the malware merely uses (public DNS resolvers, public relays or \
peers, public mining pools, public RPC endpoints, file-sharing sites);
- legitimate or renamed legitimate binaries, legitimate certificates, certificate serial numbers;
- values that are not file hashes: keys, tokens, IDs, commits, digests, header values;
- placeholders, examples, version numbers, field names, file names, victim or researcher assets.

Decide from what the article says, not from your own knowledge of the value. When the \
article presents a value as an indicator and gives no reason to doubt it, keep it."""

SCHEMA = {
    "type": "object",
    "properties": {
        "decisions": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer"},
                    "keep": {"type": "boolean"},
                    "reason": {"type": "string"},
                },
                "required": ["id", "keep", "reason"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["decisions"],
    "additionalProperties": False,
}


def _cache_key(text: str, cands: list[dict]) -> str:
    h = hashlib.sha256(MODEL.encode() + SYSTEM.encode() + text.encode())
    for c in cands:
        h.update(f"|{c['type']}:{c['value']}:{c['rule']}".encode())
    return h.hexdigest()[:32]


def _snippet(c: dict, width: int = 220) -> str:
    """The candidate's line, cut to about `width` characters around the value."""
    line = " ".join(c["context"].split())
    plain = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", ".", line, flags=re.I).lower()
    i = plain.find(c["value"])
    if len(line) <= width or i < 0:
        return line[:width]
    a = max(0, min(i - width // 2, len(line) - width))
    return ("…" if a else "") + line[a:a + width] + ("…" if a + width < len(line) else "")


def _prompt(text: str, cands: list[dict]) -> str:
    lines = [f"{i}\t{c['type']}\t{c['value']}\t{_snippet(c)}" for i, c in enumerate(cands)]
    return ("<article>\n" + text + "\n</article>\n\n"
            "Candidates (id, type, value, the line where it first appears):\n" + "\n".join(lines) +
            "\n\nReturn one decision per candidate id. Keep each reason to a few words.")


def _ask(client, text: str, cands: list[dict]) -> dict[int, dict]:
    import anthropic  # imported here so rules-only runs don't need the SDK

    with client.beta.messages.stream(
        model=MODEL,
        max_tokens=32000,
        system=SYSTEM,
        messages=[{"role": "user", "content": _prompt(text, cands)}],
        output_config={"effort": "medium", "format": {"type": "json_schema", "schema": SCHEMA}},
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
    ) as stream:
        msg = stream.get_final_message()
    if msg.stop_reason == "refusal":
        raise RuntimeError(f"model declined: {getattr(msg.stop_details, 'category', None)}")
    if msg.stop_reason == "max_tokens":
        raise RuntimeError("review output was cut off (max_tokens)")
    data = json.loads(next(b.text for b in msg.content if b.type == "text"))
    return {d["id"]: d for d in data["decisions"]}


def review(text: str, client=None, dry_run: bool = False) -> list[dict]:
    """Rules + model: return the IoCs the model keeps, each with "reason" and "rule"."""
    cands = extract(text, near_misses=True)
    if not cands:
        return []
    key = _cache_key(text, cands)
    path = os.path.join(CACHE_DIR, f"{key}.json")
    if os.path.exists(path):
        decisions = {int(k): v for k, v in json.load(open(path)).items()}
    elif dry_run:
        print(_prompt(text, cands)[-3000:])
        return [c for c in cands if c["rule"] == "kept"]
    else:
        if client is None:
            import anthropic
            client = anthropic.Anthropic()
        decisions = _ask(client, text, cands)
        os.makedirs(CACHE_DIR, exist_ok=True)
        with open(path, "w") as f:
            json.dump(decisions, f, indent=1)
    out = []
    for i, c in enumerate(cands):
        d = decisions.get(i)
        keep = d["keep"] if d else c["rule"] == "kept"  # no decision: fall back to the rules
        if keep:
            out.append({**c, "reason": d["reason"] if d else "no model decision"})
    return out
