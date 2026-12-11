"""Labeling helper: list every value shaped like a hash, IPv4 address or domain,
with its first line of context, so each can be judged by hand. Deliberately broad
and independent of the extractor's filters (only the domain ending must be a real TLD).
Run from holdout/: python tools/candidates.py <key> [<key> ...]"""
import re, sys, os
TLDS = {l.strip().lower() for l in open(os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", "pipeline", "case1", "data", "tlds.txt")) if l.strip() and not l.startswith("#")}
SEP = r"(?:\.|\[\.\]|\(\.\)|\[dot\])"
PAT = {
 "hex": re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])"),
 "ip": re.compile(rf"(?<![\d.])(?:\d{{1,3}}{SEP}){{3}}\d{{1,3}}(?![\d])"),
 "dom": re.compile(rf"(?<![\w-])(?:[a-z0-9-]+{SEP})+[a-z]{{2,24}}(?![\w-])", re.I),
}
norm = lambda v: re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", v).lower()
for k in sys.argv[1:]:
    text = open(f"articles/text/{k}.txt").read()
    print(f"\n######## {k}  ({len(text.split())} words)")
    for typ, rx in PAT.items():
        seen = {}
        for m in rx.finditer(text):
            v = norm(m.group())
            if typ == "dom" and (v.rsplit(".", 1)[-1] not in TLDS or re.fullmatch(r"[\d.]+", v)): continue
            if v in seen: seen[v][1] += 1; continue
            a = text.rfind("\n", 0, m.start()) + 1; b = text.find("\n", m.end()); b = len(text) if b < 0 else b
            line = text[a:b].strip()
            j = m.start() - a
            ctx = line if len(line) <= 160 else line[max(0, j-80):j+80]
            seen[v] = [ctx, 1, "D" if re.search(r"\[\.\]|\(\.\)|\[dot\]", m.group()) else " "]
        for v, (ctx, n, d) in seen.items():
            print(f"{typ:3} {d} x{n:<2} {v}  ::  {ctx}")
