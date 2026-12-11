# Case 1 held-out set (v1)

15 labeled articles that the extractor's rules were **not** written against. They give a fairer measure than the main test set (`../testset/`), whose 30 articles were used to tune the rules.

Built on 2026-12-10.

## How it was made

1. **Selection:** recent posts (last 75 days) from threat-reporting feeds, excluding every article that was a candidate for the main test set (`tools/find_cands.py` writes `tools/feed_posts.txt`). Picked by title only: 11 likely to have IoCs, 4 likely not. Most come from sources the rules had never seen. Two Huntress articles were dropped because the site refused automated fetches (HTTP 403).
2. **Fetching:** `tools/fetch.py` uses the pipeline collector's own page handling (Cloudflare email decoding and text extraction), so labels match the text the extractor sees.
3. **Labeling, blind:** every hash-, IP- and domain-shaped value was listed with its line of text (`tools/candidates.py`, independent of the extractor's filters) and judged by hand. Labels were written in `tools/specs.py` and built with `tools/build.py` **before** the extractor was run on any of these articles.

Same rule as the main set: keep only values the attacker controls or created.

## The 15 articles

| Source | With IoCs | Without IoCs |
| --- | --- | --- |
| Unit 42 | 2 | 1 |
| Securelist | 2 | 1 |
| Check Point Research | 2 | 0 |
| ISC SANS | 1 | 1 |
| Socket | 1 | 0 |
| ESET WeLiveSecurity | 1 | 0 |
| Sekoia | 1 | 0 |
| Step Security | 1 | 0 |
| Elastic Security Labs | 1 | 0 |
| **Total** | **11** | **4** |

Labels: 310 expected IoCs (158 SHA-256, 98 domains, 26 MD5, 21 IPv4, 7 SHA-1), 38 look-alikes that must not be returned as hashes (Docker digests, git commits, import hashes, PE section hashes), and 56 excluded values with reasons.

## Differences from the main test set

- **Focus types only.** Labels cover MD5, SHA-1, SHA-256, IPv4 and domains, plus look-alikes and exclusions. URLs, packages, wallets and other types are not labeled.
- **No context or time-window fields.** Each IoC has value, type, source URL, article date, role, and actor when known.

## Using it

From `Agentic DaC/pipeline/`:

```bash
.venv/bin/python -m case1.score --testset ../research/phase1/holdout --errors
```

`articles/` (fetched text and HTML) is local only. Re-create it with `tools/fetch.py`; pages change over time, so a fresh fetch may not match the labels exactly.

## Keeping it held out

After the first score, generic fixes were made for the patterns it exposed (PE section hashes, import hashes, values marked benign, a bug that read a bulleted IP list as a range, shared-hosting subdomains). The set has therefore influenced the rules once. Further tuning against it makes it less useful; a new held-out set is the way to get the next fair measure.
