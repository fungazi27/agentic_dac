import json, re, sys, time, urllib.request
import trafilatura
d = json.load(open(sys.argv[1]))
want = ["Unpacking the SoftwareOK", "Threat actors use AI-assisted framework", "Reconstructing UAT-10147", "WFX Phantom", "Backdoored PHP Obfuscator", "PolinRider Malware"]
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130 Safari/537.36"
RX = {"sha256": r"\b[a-f0-9]{64}\b", "sha1": r"\b[a-f0-9]{40}\b", "md5": r"\b[a-f0-9]{32}\b",
      "ipv4": r"\b(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}\b", "defanged_dom": r"\b[a-z0-9-]+(?:\[\.\][a-z0-9-]+)+\b",
      "hxxp": r"\bhxxps?", "plain_url": r"\bhttps?://[^\s\"'<>]+", "cve": r"CVE-\d{4}-\d+", "attack_id": r"\bT1\d{3}(?:\.\d{3})?\b",
      "filepath": r"[A-Za-z]:\\[^\s]+|/tmp/[^\s]+", "regkey": r"HKLM\\|HKCU\\|HKEY_"}
for f in d["feeds"]:
    for e in f.get("entries", []):
        if any(w in e["title"] for w in want):
            time.sleep(2)
            try:
                html = urllib.request.urlopen(urllib.request.Request(e["link"], headers={"User-Agent": UA, "Accept": "*/*"}), timeout=25).read().decode("utf-8", "replace")
            except Exception as ex:
                print("##", f["name"], "FAIL", ex); continue
            t = trafilatura.extract(html, include_tables=True, favor_recall=True) or ""
            low = html.lower()
            print(f"## {f['name']} | {e['title'][:60]} | words={len(t.split())} | <pre>={low.count('<pre')} <table>={low.count('<table')} <img>={low.count('<img')}")
            print("   counts:", {k: len(set(re.findall(v, t, re.I))) for k, v in RX.items() if re.search(v, t, re.I)})
            m = re.search(r"(?i)indicators of compromise|\biocs\b", t)
            if m: print("   IOC SECTION:", re.sub(r"\s+", " ", t[m.start():m.start() + 420]))
            imgs = [a for a in re.findall(r'<img[^>]+alt="([^"]{0,80})"', html) if re.search(r"(?i)ioc|indicator|hash|table|screenshot|code", a)]
            if imgs: print("   images w/ IoC-ish alt text:", imgs[:4])
