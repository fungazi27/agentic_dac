import re, sys
PAT = re.compile(r"\b[a-fA-F0-9]{32,64}\b|\b(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}\b|\[\.\]|hxxp|\bT1\d{3}(?:\.\d{3})?\b|[a-z0-9-]+\.(?:com|net|org|io|xyz|top|ru|cn|app|dev|sh|cc|me|info|site|online|pw|tk|link|live|cloud|workers\.dev)\b|@[\w.-]+@?\d|\b0x[a-fA-F0-9]{40}\b|wallet|telegram|discord|pastebin|github\.com/")
for k in sys.argv[1:]:
    lines = open(f"text/{k}.txt").read().split("\n")
    start = next((i for i,l in enumerate(lines) if re.search(r"^(#+\s*)?(indicators? of compromise|iocs?\b|indicators\b|observables|network indicators|file indicators)", l.strip(), re.I)), None)
    print(f"\n######## {k}  lines={len(lines)} ioc_section_at={start}")
    for i,l in enumerate(lines):
        if (start is not None and i >= start) or PAT.search(l):
            print(f"{i:4}: {l[:400]}")
