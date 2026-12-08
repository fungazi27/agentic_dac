# Pipeline

Code for the agent's stages. Each case has its own folder.

## Case 1: IoC extraction (`case1/`)

Reads article links from the feed app, fetches each page, and extracts hashes (MD5, SHA-1, SHA-256), IPv4 addresses and domains into a SQLite ledger. Rules only, no model.

| File | What it does |
| --- | --- |
| `collect.py` | Reads `latest_cyber_news.json` from the feed app, fetches new links (3 seconds between requests to the same site), decodes values hidden by Cloudflare email protection, extracts text with trafilatura, runs the extractor and writes the ledger. Raw HTML is never saved. |
| `extract.py` | The extractor: undoes defanging, finds candidates with patterns, then filters them (see the module docstring for the rules). |
| `ledger.py` | SQLite ledger (`data/case1.db`): one row per article (normalized URL, source, dates, fetch status, content hash, text path, empty story ID) and one row per IoC. Used to skip links already processed. |
| `score.py` | Scores the extractor on the labeled test set in `research/phase1/testset/`. |
| `lists.py` | Downloads the reference lists into `data/`. |
| `data/` | `tlds.txt` (IANA top-level domains), `allowlist_domains.txt` (legitimate services), `shared_services.txt` (tunnels and hosting where a subdomain belongs to one user), `allowlist_ips.txt` (Cloudflare ranges). Local only: `popular_domains.txt` (Tranco top 200,000), `case1.db`, `text/`. |

### Setup and running

From this folder, with Python 3.10 or later:

```bash
pip install -r requirements.txt
```

```bash
python -m case1.lists
```

```bash
python -m case1.collect
```

```bash
python -m case1.score --errors
```

`case1.lists` is needed once (and now and then to refresh). Without `popular_domains.txt` the extractor still runs but returns more legitimate domains. `case1.score` needs the test set's local article copies (`research/phase1/testset/articles/`, made by its `tools/fetch.py`).

### Results (2026-12-08)

**Test set (30 articles, 266 expected IoCs):** 99.6% precision, 100% recall. Target is 95% for both (Decision Log, 2026-12-08). The one wrong value is an IP the article calls "a known VPN endpoint", which only reading the sentence can tell.

This score is optimistic: the rules were tuned on these same 30 articles. A held-out set of new articles is needed for a fair number.

**First live run (feed app output for Dec 1 to 7, 63 links):** 61 pages fetched, 2 refused (Dark Reading, HTTP 403), 94 IoCs from 8 articles. A read-through of the output found one legitimate domain (`gnutls.org`) among the domains. It also showed that plain-text typosquat domains listed without attacker wording are missed (`frebsd.org`, `pyython.org` in a post about typosquatting).

### Known limits

- Plain (not defanged) domains are kept only when words like "domain", "C2", "exfiltration", "malicious" or "block" come shortly before them. Domains named in a plain list without such words are missed.
- Whether a value belongs to the attacker sometimes depends on the sentence ("a known VPN endpoint", "the Host header"). Rules catch common patterns only; this is where a model would help.
- Hash filtering relies on table headers and the words just before a value (commit, key, revision, digest). Hashes in unusual layouts may slip through either way.
- The allowlist and popular-domain list drop abused legitimate services by design (Decision Log, 2026-12-08: keep only values the attacker controls or created). A compromised popular site is dropped too.
