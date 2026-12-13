"""Model step for Case 2: map behaviors described in prose to ATT&CK.

The stated-ID extractor (extract.py) only finds technique IDs the article writes
out. Most articles describe what the attacker did without naming IDs, so this
step sends the article to Claude with the full v20.1 technique list and asks for
each attacker behavior, its technique and a verbatim quote.

The model's answer is checked in code before it is used:
- IDs are mapped through revocations; unknown or deprecated IDs are dropped.
- Quotes that aren't in the article (after the same normalization as the labels)
  are dropped; a technique with no quote left is dropped.
- The stated IDs from extract.py are merged in and keep method "stated".

Answers are cached in data/model_cache/ (local only) by model, prompt and article
text, so re-scoring does not call the API again.

Credentials: the zero-argument client reads ANTHROPIC_API_KEY or an
`ant auth login` profile.

    from case2.model import extract_with_model
    records, rejected = extract_with_model(text)
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

from .attack import TECH, VERSION, norm, resolve
from .extract import MAX_QUOTES, extract

MODEL = "claude-opus-5-5"
EFFORT = "medium"
HERE = os.path.dirname(os.path.abspath(__file__))
CACHE_DIR = os.path.join(HERE, "data", "model_cache")

# Rough prices for the dry-run estimate (USD per million tokens, Claude Opus 5.5).
PRICE_IN, PRICE_CACHE_WRITE, PRICE_CACHE_READ, PRICE_OUT = 4.00, 5.00, 0.20, 20.00
EST_OUTPUT_TOKENS = 6000  # answer plus thinking, a guess until real runs are measured

RULES = f"""You map attacker behavior in a threat-intelligence article to MITRE ATT&CK \
Enterprise techniques ({VERSION}).

What counts: behavior that this article's attacker, or its malware, performed or is able \
to perform.

What does not count:
- defender advice, detection rules, hunting queries and mitigations;
- hypotheticals ("an attacker could..."), and what a vulnerability would allow in general \
when the article does not say an attacker did it;
- other actors mentioned only for comparison or attribution;
- behavior that only fits ATT&CK for ICS or Mobile.

How to map:
- Use the sub-technique when the text supports it, otherwise the parent technique.
- Use only IDs from the technique list below. Do not use revoked IDs.
- One entry per technique. If the article writes a technique ID itself, include it.
- Prefer fewer, well-supported techniques over many guesses. Skip steps that are only \
implied (for example, assuming execution happened because a file was dropped).

Evidence: for each technique give one to three quotes copied exactly from the article: \
the shortest span (a phrase or one sentence, under 300 characters) that shows the \
behavior. Copy the characters as they appear; do not paraphrase, join separate passages \
or add ellipses.

Confidence: "high" when the article states the ID or names the behavior in the \
technique's own terms; "medium" when the behavior is clearly described but not named.

If the article describes no attacker behavior (an advisory, product news, a detection \
write-up), return an empty list."""


def _technique_list() -> str:
    rows = [f"{tid}\t{info['name']}\t{','.join(info['tactics'])}"
            for tid, info in sorted(TECH.items()) if info["status"] == "active"]
    return "Technique list (id, name, tactics):\n" + "\n".join(rows)


SYSTEM = RULES + "\n\n" + _technique_list()

SCHEMA = {
    "type": "object",
    "properties": {
        "behaviors": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "technique": {"type": "string"},
                    "confidence": {"type": "string", "enum": ["high", "medium"]},
                    "quotes": {"type": "array", "items": {"type": "string"}},
                    "reason": {"type": "string"},
                },
                "required": ["technique", "confidence", "quotes", "reason"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["behaviors"],
    "additionalProperties": False,
}


def _prompt(text: str) -> str:
    return ("<article>\n" + text + "\n</article>\n\n"
            "List the ATT&CK techniques for the attacker behavior in this article. "
            "Keep each reason to a few words.")


def _cache_key(text: str) -> str:
    h = hashlib.sha256(f"{MODEL}|{EFFORT}|".encode() + SYSTEM.encode() + _prompt(text).encode())
    return h.hexdigest()[:32]


def _ask(client, text: str) -> dict:
    with client.beta.messages.stream(
        model=MODEL,
        max_tokens=64000,
        system=[{"type": "text", "text": SYSTEM, "cache_control": {"type": "ephemeral"}}],
        messages=[{"role": "user", "content": _prompt(text)}],
        output_config={"effort": EFFORT, "format": {"type": "json_schema", "schema": SCHEMA}},
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
    ) as stream:
        msg = stream.get_final_message()
    if msg.stop_reason == "refusal":
        raise RuntimeError(f"model declined: {getattr(msg.stop_details, 'category', None)}")
    if msg.stop_reason == "max_tokens":
        raise RuntimeError("model output was cut off (max_tokens)")
    data = json.loads(next(b.text for b in msg.content if b.type == "text"))
    u = msg.usage
    data["usage"] = {"input": u.input_tokens, "output": u.output_tokens,
                     "cache_write": u.cache_creation_input_tokens or 0,
                     "cache_read": u.cache_read_input_tokens or 0, "model": msg.model}
    return data


def estimate(text: str, first: bool) -> tuple[int, float]:
    """Rough input tokens and cost for one article (about 4 characters per token).
    The system prompt is written to the cache on the first call and read after."""
    sys_t, art_t = len(SYSTEM) // 4, len(_prompt(text)) // 4
    cost = (sys_t * (PRICE_CACHE_WRITE if first else PRICE_CACHE_READ) + art_t * PRICE_IN
            + EST_OUTPUT_TOKENS * PRICE_OUT) / 1e6
    return sys_t + art_t, cost


def _check(text: str, answer: dict) -> tuple[list[dict], list[dict]]:
    """Validate the model's behaviors. Returns (kept records, rejected entries with why)."""
    body = norm(text)
    kept: dict[str, dict] = {}
    rejected = []
    for b in answer.get("behaviors", []):
        sid = b["technique"].strip().upper().replace("_", ".")
        tid = resolve(sid)
        if tid is None:
            rejected.append({**b, "why": "unknown or deprecated ID"})
            continue
        good = [q.strip() for q in b["quotes"] if q.strip() and norm(q) in body]
        if not good:
            rejected.append({**b, "why": "no quote found in the article"})
            continue
        rec = kept.setdefault(tid, {
            "technique": tid, "name": TECH[tid]["name"], "tactics": TECH[tid]["tactics"],
            "confidence": b["confidence"], "method": "model", "stated_as": [], "quotes": [],
            "reason": b.get("reason", ""),
        })
        if sid != tid and sid not in rec["stated_as"]:
            rec["stated_as"].append(sid)
        if b["confidence"] == "high":
            rec["confidence"] = "high"
        for q in good:
            if q not in rec["quotes"] and len(rec["quotes"]) < MAX_QUOTES:
                rec["quotes"].append(q)
    return list(kept.values()), rejected


def extract_with_model(text: str, client=None, dry_run: bool = False, first: bool = True):
    """Stated IDs plus the model's techniques. Returns (records, rejected).

    With dry_run=True and no cached answer, prints the size and cost estimate and
    returns the stated IDs only; no API call is made.
    """
    stated = extract(text)
    path = os.path.join(CACHE_DIR, f"{_cache_key(text)}.json")
    if os.path.exists(path):
        answer = json.load(open(path, encoding="utf-8"))
    elif dry_run:
        tokens, cost = estimate(text, first)
        print(f"  dry run: ~{tokens:,} input tokens, ~${cost:.3f} (not called)", file=sys.stderr)
        return stated, []
    else:
        if client is None:
            import anthropic
            client = anthropic.Anthropic()
        answer = _ask(client, text)
        os.makedirs(CACHE_DIR, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(answer, f, indent=1)
    model_recs, rejected = _check(text, answer)
    merged = {r["technique"]: r for r in model_recs}
    for r in stated:  # stated IDs win: same technique keeps method "stated"
        if r["technique"] in merged:
            extra = [q for q in merged[r["technique"]]["quotes"] if q not in r["quotes"]]
            r = {**r, "quotes": (r["quotes"] + extra)[:MAX_QUOTES]}
        merged[r["technique"]] = r
    return sorted(merged.values(), key=lambda r: r["technique"]), rejected


if __name__ == "__main__":
    # Print the prompt for one article file, for checking: python -m case2.model PATH
    t = open(sys.argv[1], encoding="utf-8").read()
    print(SYSTEM[:3000] + "\n...\n")
    print(_prompt(t)[:2000])
    tok, cost = estimate(t, True)
    print(f"\n~{len(SYSTEM) // 4:,} system tokens, ~{tok:,} total input, ~${cost:.3f} first call")
