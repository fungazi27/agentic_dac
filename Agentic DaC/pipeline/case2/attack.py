"""ATT&CK Enterprise v20.1 lookups for Case 2.

Reads the technique table and revoked-ID map kept with the labels in
research/case2/attack/, so the extractor and the labels use the same version.
"""
from __future__ import annotations

import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ATTACK = os.path.normpath(os.path.join(HERE, "..", "..", "research", "case2", "attack"))
VERSION = "enterprise 20.1"

TECH: dict[str, dict] = {}
for line in open(os.path.join(ATTACK, "techniques.tsv"), encoding="utf-8"):
    tid, name, tactics, status = line.rstrip("\n").split("\t")
    if tid == "id":
        continue
    TECH[tid] = {"name": name, "tactics": [t for t in tactics.split(",") if t], "status": status}
REVOKED_BY: dict[str, str] = json.load(open(os.path.join(ATTACK, "revoked_by.json"), encoding="utf-8"))


def resolve(tid: str) -> str | None:
    """Return the active technique for an ID, following revocations; None if unknown or deprecated."""
    seen = set()
    while tid in REVOKED_BY and tid not in seen:
        seen.add(tid)
        tid = REVOKED_BY[tid]
    info = TECH.get(tid)
    return tid if info and info["status"] == "active" else None


def parent(tid: str) -> str:
    return tid.split(".")[0]


_WS = re.compile(r"\s+")
_TRANS = str.maketrans({"‘": "'", "’": "'", "“": '"', "”": '"', "–": "-",
                        "—": "-", "‑": "-", " ": " ", " ": " "})


def norm(text: str) -> str:
    """Normalization used to check that a quote appears in an article (same as the label build)."""
    return _WS.sub(" ", text.translate(_TRANS)).strip().lower()
