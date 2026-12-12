# Case 1 held-out set (v2)

17 labeled articles that the extractor's rules were **not** written against. They were built after the generic fixes that held-out set v1 (`../holdout/`) prompted, so this is the fair measure of the current rules.

Built on 2026-12-10.

## How it was made

Same method as v1 (see `../holdout/README.md`):

1. **Selection:** recent posts from the same feed list (`../holdout/tools/feed_posts.txt`), excluding every article already used in the main test set or in v1. Picked by title only, in `tools/cands.txt`: 11 likely to have IoCs, 7 likely not. One SentinelOne article was dropped because the site rate-limited the fetch (HTTP 429).
2. **Fetching:** `tools/fetch.py` uses the pipeline collector's own page handling, so the labels match the text the extractor sees.
3. **Labeling, blind:** every hash-, IP- and domain-shaped value was listed with its line (`tools/candidates.py`) and judged by hand. Labels were written in `tools/specs.py` and built with `tools/build.py` **before** the extractor was run on any of these articles.

Same rule as before: keep only values the attacker controls or created.

Judgement calls made in this set:
- **Certificates:** hashes of attacker TLS and RDP certificates count as IoCs, as in the main set. Hashes of legitimate certificates and certificate serial numbers do not.
- **Excluded:**
  - public Yggdrasil peers that a backdoor uses to join that network;
  - renamed legitimate binaries (an Avast component, a signed Adobe helper);
  - public services such as webhook.site, filebin, catbox, a public mining pool and Ethereum RPC providers.
- **Included:**
  - tool hashes listed in an article's IoC table (FRP, SoftEther, NetExec);
  - a vulnerable driver the attacker dropped;
  - attacker tenants on SharePoint and CDN hosts.

## The 17 articles

| Source | With IoCs | Without IoCs |
| --- | --- | --- |
| Check Point Research | 2 | 1 |
| ESET WeLiveSecurity | 2 | 1 |
| Securelist | 2 | 0 |
| Unit 42 | 1 | 1 |
| Elastic Security Labs | 1 | 1 |
| Sekoia | 1 | 0 |
| Aikido | 1 | 0 |
| Step Security | 0 | 1 |
| ISC SANS | 0 | 1 |
| Socket | 0 | 1 |
| **Total** | **10** | **7** |

**Labels:**
- 404 expected IoCs: 177 IPv4, 135 SHA-256, 66 domains, 16 SHA-1 and 10 MD5.
- 92 excluded values, each with a reason.

## Using it

From `Agentic DaC/pipeline/`:

```bash
.venv/bin/python -m case1.score --testset ../research/phase1/holdout2 --errors
```

`articles/` (fetched text and HTML) is local only. Re-create it with `tools/fetch.py`.

## Keeping it held out

No rules have been changed based on this set. If they are, note it here, as for v1.
