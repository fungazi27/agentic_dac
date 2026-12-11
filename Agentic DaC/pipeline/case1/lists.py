"""Download the reference lists the extractor uses into case1/data/.

    python -m case1.lists

- tlds.txt: IANA list of top-level domains (committed; refresh now and then).
- public_suffix_private.txt: the private section of the Public Suffix List
  (publicsuffix.org): shared hosting and dynamic DNS where each subdomain
  belongs to one user (it.com, duckdns.org, pages.dev, ...). Not committed.
- popular_domains.txt: the 200,000 most popular domains from the Tranco list
  (tranco-list.eu, free for research use). Not committed; the extractor runs
  without it but returns more legitimate domains.
"""
import io
import os
import urllib.request
import zipfile

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
TOP_N = 200_000
UA = {"User-Agent": "agentic-dac-case1/0.1"}


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
        return r.read()


def main() -> None:
    os.makedirs(DATA, exist_ok=True)
    tlds = fetch("https://data.iana.org/TLD/tlds-alpha-by-domain.txt")
    open(os.path.join(DATA, "tlds.txt"), "wb").write(tlds)
    print("tlds.txt:", tlds.count(b"\n") - 1, "TLDs")

    psl = fetch("https://publicsuffix.org/list/public_suffix_list.dat").decode()
    private = [l.strip().lstrip("*.!") for l in psl.split("===BEGIN PRIVATE DOMAINS===", 1)[1].splitlines()
               if l.strip() and not l.startswith("//")]
    with open(os.path.join(DATA, "public_suffix_private.txt"), "w") as f:
        f.write("# Public Suffix List, private section, downloaded by case1/lists.py\n" + "\n".join(private) + "\n")
    print("public_suffix_private.txt:", len(private), "suffixes")

    z = zipfile.ZipFile(io.BytesIO(fetch("https://tranco-list.eu/top-1m.csv.zip")))
    rows = z.read(z.namelist()[0]).decode().splitlines()[:TOP_N]
    with open(os.path.join(DATA, "popular_domains.txt"), "w") as f:
        f.write("# Tranco top %d, downloaded by case1/lists.py\n" % TOP_N)
        f.write("\n".join(r.split(",", 1)[1] for r in rows) + "\n")
    print("popular_domains.txt:", len(rows), "domains")


if __name__ == "__main__":
    main()
