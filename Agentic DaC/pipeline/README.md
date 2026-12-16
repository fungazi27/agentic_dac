# Pipeline

Code for the agent's stages. Each case has its own folder.

## Case 1: IoC extraction (`case1/`)

Reads article links from the feed app, uses the full text the feed carries (or fetches the page when it doesn't), and extracts hashes (MD5, SHA-1, SHA-256), IPv4 addresses and domains into a SQLite ledger. Rules find and filter candidates; an optional model step (`--model`) reviews the calls that depend on the sentence.

| File | What it does |
| --- | --- |
| `collect.py` | Reads `latest_cyber_news.json` from the feed app. For each new link it uses the feed's full text from `backend/output/latest_article_content.json` when that text has at least 150 words and isn't a teaser; otherwise it fetches the page (3 seconds between requests to the same site). It records which source was used (`text_source`), decodes values hidden by Cloudflare email protection, extracts text with trafilatura, runs the extractor and writes the ledger. Raw HTML is never saved. |
| `extract.py` | The extractor: undoes defanging, finds candidates with patterns, then filters them (see the module docstring for the rules). |
| `review.py` | Optional model review. Sends the article and every candidate (values the rules kept, plus near misses: values the article defanged, or hashes on a line naming a hash type, that the rules rejected) to Claude (`claude-opus-5-5`), which keeps or drops each one under the labeling rule. Decisions are cached in `data/review_cache/` (local only), so re-runs don't call the API again. |
| `ledger.py` | SQLite ledger (`data/case1.db`): one row per article (normalized URL, source, dates, fetch status, content hash, text path, empty story ID) and one row per IoC. Used to skip links already processed. |
| `score.py` | Scores the extractor on a labeled set: the main test set in `research/phase1/testset/` (used to tune the rules) or, with `--testset`, a held-out set: `research/phase1/holdout/` (v1, influenced the rules once) or `research/phase1/holdout2/` (v2, not used to change any rule). |
| `report.py` | Writes a Markdown report of a live run from the ledger. |
| `lists.py` | Downloads the reference lists into `data/`. |
| `data/` | `tlds.txt` (IANA top-level domains), `allowlist_domains.txt` (legitimate services), `shared_services.txt` (tunnels and hosting where a subdomain belongs to one user), `allowlist_ips.txt` (Cloudflare, GitHub and public DNS resolver ranges). Local only: `public_suffix_private.txt` (shared hosting and dynamic DNS from the Public Suffix List), `popular_domains.txt` (Tranco top 200,000), `case1.db`, `text/`. |

### Setup and running

From this folder, with Python 3.10 or later:

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

```bash
.venv/bin/python -m case1.lists
```

```bash
.venv/bin/python -m case1.collect
```

```bash
.venv/bin/python -m case1.score --errors
```

```bash
.venv/bin/python -m case1.score --testset ../research/phase1/holdout --errors
.venv/bin/python -m case1.score --testset ../research/phase1/holdout2 --errors
```

Add `--model` to `case1.score` or `case1.collect` to run the model review step. It needs Anthropic API credentials: `ant auth login`, or set `ANTHROPIC_API_KEY`. `case1.score --model --dry-run` prints the prompts without calling the API.

To save results as Markdown in `case1/results/` (local only, not in git):

```bash
.venv/bin/python -m case1.score --report case1/results/$(date +%F)_testset_score.md
```

```bash
.venv/bin/python -m case1.report --out case1/results/$(date +%F)_live_run.md
```

`case1.lists` is needed once (and now and then to refresh). Without `popular_domains.txt` the extractor still runs but returns more legitimate domains. `case1.score` needs the test set's local article copies (`research/phase1/testset/articles/`, made by its `tools/fetch.py`).

### Known limits

- Plain (not defanged) domains are kept only when words like "domain", "C2", "exfiltration", "malicious" or "block" come shortly before them. Domains named in a plain list without such words are missed.
- Whether a value belongs to the attacker sometimes depends on the sentence ("a known VPN endpoint", "public peers", "renamed legitimate binary"). Rules alone catch common patterns only; the `--model` step is for these cases. It reviews only values the rules found or nearly found, so a plain value the rules never matched is still missed.
- Hash filtering relies on table headers, the words just before a value, and the label above a bare value (commit, key, revision, digest, import hash). Keys described only in a sentence ("uses different keys to encrypt ...: <value>") still slip through.
- A plain IP in an article that defangs its other IPs is dropped, even when the sentence calls it the attack source.
- Telling a legitimate but abused service, or a placeholder, from attacker infrastructure when both are defanged ("a consumer bot-building service", "placeholder domain") needs the sentence.
- The allowlist and popular-domain list drop abused legitimate services by design (Decision Log, 2026-12-08: keep only values the attacker controls or created). A compromised popular site is dropped too.

## Case 2: ATT&CK mapping (`case2/`)

Case 2 reads an article and returns the ATT&CK Enterprise v20.1 techniques that the attacker it describes used. Each technique comes with a verbatim evidence quote. The labeled sets and the labeling rules are in [`research/case2/`](../research/case2/README.md).

| File | What it does |
| --- | --- |
| `case2/attack.py` | Loads the v20.1 technique table and the revoked-ID map from `research/case2/attack/` |
| `case2/extract.py` | The code-only part of the method. It reads technique IDs that the article writes itself (tables, lists, the shorthand `T1059.006 / .001`, and YARA tags like `T1071_001`). It maps revoked IDs to their replacements, drops IDs that don't exist, and keeps the line each ID is on as the quote |
| `case2/model.py` | The model step, for behaviors described only in prose. It sends the article and the full v20.1 technique list to Claude (`claude-opus-5-5`, effort medium; the technique list is cached between calls), which returns each attacker behavior with a technique ID, a confidence and verbatim quotes. Code then checks the answer: revoked IDs are mapped, unknown IDs are dropped, quotes not in the article are dropped, and a technique with no quote left is dropped. The stated IDs from `extract.py` are merged in. Answers are cached in `case2/data/model_cache/` (local only), so re-scoring doesn't call the API again |
| `case2/score.py` | Scores against the labels. Technique level is the target (90% precision, 80% recall). Exact-ID accuracy is reported separately, and recall is split into "stated in text" and "prose only". A returned technique whose quote isn't in the article counts as wrong |

The model step needs Anthropic API credentials: `ant auth login`, or set `ANTHROPIC_API_KEY`. `--dry-run` estimates the size and cost of each call without calling the API (about $2 for the main set).

```bash
.venv/bin/python -m case2.score --errors
.venv/bin/python -m case2.score --set holdout
.venv/bin/python -m case2.score --report case2/results/$(date +%F)_main_score.md
.venv/bin/python -m case2.score --model --dry-run
.venv/bin/python -m case2.score --model --errors
```

Score the held-out set once per method, and don't tune against it. Reports go to `case2/results/` (local only, not in git). The scorer needs the phase 1 articles saved locally under `research/phase1/*/articles/text/`.

## Case 3: story grouping (`case3/`)

Case 3 groups articles that retell the same story, so a claim repeated by many sites counts once per story, not once per article. It then keeps every claim (IoCs from Case 1, ATT&CK techniques from Case 2) in an evidence store with its sources, dates, story and confidence. The design, labeled sets and source tiers are in [`research/case3/`](../research/case3/README.md).

| File | What it does |
| --- | --- |
| `case3/group.py` | Links two articles at most 14 days apart when they share a CVE named in both titles or openings, or a Case 1 IoC, or when the TF-IDF similarity of their titles and first 300 words is at least 0.20. Articles from the same source need 0.45, because one site's posts share its own vocabulary. An article naming more than 8 CVEs (a Patch Tuesday list, a yearly review) gets no CVE links. Stories are the connected groups of linked articles. Reads the Case 1 ledger and doesn't change it |
| `case3/store.py` | Builds the evidence store (`case3/data/evidence.db`, local only) from the Case 1 ledger: stories, the articles in each, sources with their tiers (`research/case3/source_tiers.tsv`; unlisted sources get tier 3), claims, and one evidence row per claim per article with its quote. Claims are the ledger's IoCs and the ATT&CK IDs articles state (Case 2 `extract.py`). Inside a story, the earliest article reporting a claim is its origin and the rest are echoes. Support (distinct stories) and confidence are computed when read. High: a tier 1 origin with high extraction confidence, or 2+ stories. Medium: one story from a tier 1 or 2 source. Low: everything else, and any claim seen only in tier 3 sources. `build` rebuilds the whole store and fills the ledger's `story_id` |
| `case3/score.py` | Scores grouping pairwise against the labels: every pair is same story, different story or neutral (borderline members, related stories, roundups). Target 90% recall, 85% precision. Recall is also shown per story |

```bash
.venv/bin/python -m case3.store build
.venv/bin/python -m case3.store stories
.venv/bin/python -m case3.store top
.venv/bin/python -m case3.store show sha256:<hash>
.venv/bin/python -m case3.store show T1190
```

```bash
.venv/bin/python -m case3.score --errors
.venv/bin/python -m case3.score --sweep
.venv/bin/python -m case3.score --set holdout
.venv/bin/python -m case3.score --report case3/results/$(date +%F)_main_score.md
```

The thresholds were set on the main set only. Score the held-out set once per method, and don't tune against it. Reports go to `case3/results/` (local only, not in git). The scorer reads article text from the Case 1 ledger, so the labeled articles must have been collected first.

Also changed for Case 3: `case1/collect.py` now drops CSS rules left at the start of article text (Malwarebytes feed items began with them). Texts already in the ledger aren't rewritten; `case3/group.py` applies the same cleanup when it reads them.

## Case 7: detection-as-code pipeline (`case7/`)

Case 7 takes a Sigma rule and its test events through every check, then writes either an approval package for a reviewer or a block report that says which check failed. The design is in [`research/case7/`](../research/case7/README.md). Rules live in [`detections/`](../detections/): `rules/` holds the Sigma files, `tests/` the test events for each rule (same file name), and `benign/` the normal-activity sets for the false-positive check.

| File | What it does |
| --- | --- |
| `case7/stages.py` | The checks, in order; the first failure stops the run. **lint:** valid YAML and Sigma, pySigma's validators (including ATT&CK tags against its own copy), required fields. **metadata:** ATT&CK tags active in the pinned ATT&CK copy, every field known for the log source (`case7/fields.yml`), every evidence claim in the Case 3 store at medium confidence or better and matching a tag, at least 2 positive and 1 negative test events with one positive not from the article the rule was written from. **convert:** Splunk SPL with the pySigma Splunk backend. **unit:** the rule as SQL in an in-memory SQLite table; every positive must match and no negative. **fp:** the benign set for the log source; high and critical rules may match nothing, medium 1, low 3. **lab:** not built yet, always reported as not run |
| `case7/run.py` | Runs the stages on chosen rules, or all of `detections/rules/`. Writes `package.md` (the approval package: checks, Splunk search, rule, evidence with confidence and sources, tests, expected false positives, known gaps), `rule.md` and `log.json` (every stage with timing, the commit, tool versions) per rule. Exit code 1 if any rule is blocked |
| `case7/score.py` | Runs the pipeline on the test set (`research/case7/testset/manifest.yml`): good rules must pass, and each broken rule must be blocked at the stage meant to catch it |

```bash
.venv/bin/python -m case7.run
.venv/bin/python -m case7.run ../detections/rules/win_run_key_programdata.yml
.venv/bin/python -m case7.score --report
```

A rule is Sigma plus two project fields: `evidence` (claims in the Case 3 store, such as `technique:T1505.003` or `sha256:<hash>`) and `inspired_by` (the article the rule was written from). Each test event names its source (`dataset`, `lab`, `handwritten` or `article`) and a reference. The metadata stage needs the Case 3 evidence store, which is local only, so the pipeline doesn't run in CI yet. Reports go to `case7/results/` (local only, not in git).
