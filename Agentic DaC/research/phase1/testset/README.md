# Case 1 IoC extraction test set (v1)

30 hand-labeled articles used to measure the Case 1 IoC extractor. For each article, the labels say which indicators a correct extractor should return, which values look like indicators but must not be returned, and how the article describes TTPs.

Built on 2026-12-08 from the Phase 1 shortlist sources (Decision Log, 2026-12-08).

## Labeling caveat

The labels were made by Claude (Opus 5.5) alone, at the project owner's request. The agent that will be tested may run on a similar model, so the labels reflect the same kind of judgment it will make. Spot-check a sample of articles before relying on scores, and treat disagreements between the extractor and the labels as questions, not automatic failures.

## Contents

| Path | What it is | In git |
| --- | --- | --- |
| `labels/<id>.json` | One label file per article | Yes |
| `index.csv` | One row per article: source, date, counts, title, URL | Yes |
| `talos_github/` | Talos IoC files for the two Talos articles whose IoCs are only on GitHub | Yes |
| `tools/` | Scripts and label specs used to build the set | Yes |
| `articles/text/`, `articles/html/` | Cleaned text and raw HTML of each article, as fetched on 2026-12-08 | No (other sites' content; local only) |

The labels were written against `articles/text/`. If a page changes later, re-fetching it may give different text; keep the local copies for repeatable tests.

## The 30 articles

| | With IoCs | Without IoCs | Total |
| --- | --- | --- | --- |
| Step Security | 8 | 1 | 9 |
| Elastic Security Labs | 6 | 1 | 7 |
| Microsoft Security | 2 | 2 | 4 |
| Talos Intelligence | 3 | 1 | 4 |
| ISC SANS | 3 | 1 | 4 |
| NVISO Labs | 1 | 1 | 2 |
| **Total** | **23** | **7** | **30** |

The 7 articles without IoCs (vulnerability write-ups, a Patch Tuesday summary, a detection-engineering post, a honeypot diary, and two technique articles) check that the extractor returns nothing when there is nothing to find.

Totals: 384 IoCs in article text, 13 more only in Talos' GitHub files, and 75 excluded look-alikes.

## Label file format

```json
{
  "id": "0bc0d6cc25",
  "source": "Step Security",
  "url": "https://...",
  "title": "...",
  "article_date": "2026-11-26",
  "has_iocs": true,
  "actor_or_campaign": "PolinRider malware (...)",
  "iocs": [
    {
      "value": "95.135.181.84",
      "type": "ipv4",
      "source_url": "https://...",
      "article_date": "2026-11-26",
      "actor_or_campaign": "PolinRider malware (...)",
      "role": "C2 server",
      "time_window": "current, since 2026-11-12",
      "context": "| Server IPs | 95.135.181.84 | Current, since Nov 12 |"
    }
  ],
  "linked_iocs": null,
  "excluded_lookalikes": [
    {"value": "1rpc.io", "reason": "legitimate Ethereum RPC service"}
  ],
  "ttp": {"attack_ids_stated": [], "notes": "..."},
  "notes": "...",
  "labeled_by": "Claude (Opus 5.5), alone",
  "labeled_on": "2026-12-08"
}
```

- **Required IoC fields:** `value` (defanging undone), `type`, `source_url`, `article_date`.
- **Optional IoC fields:** `actor_or_campaign`, `role`, `time_window`, `context`, filled only when the article states them.
- **`context`** is the line of article text the value came from. Every IoC's context was found automatically in the saved text, which checks the value for typos. For package versions and email addresses hidden by Cloudflare (see below), the context is the nearby label instead.
- **`linked_iocs`** holds IoCs published outside the article (Talos' GitHub repository). The extractor is not expected to find these in the page; they are ground truth for a later step that follows links.
- **`excluded_lookalikes`** are values in the article that match an indicator pattern but must not be returned, with the reason.
- **`ttp.attack_ids_stated`** lists ATT&CK IDs written in the article (detected automatically, plus NVISO's IDs written as YARA tags). It does not include techniques described only in prose.

## Rules used

- **Keep only values the attacker controls or created** (Decision Log, 2026-12-08). Drop legitimate services even when abused (`api.telegram.org`, `webhook.site`, `gofile.io`, public RPC nodes, IP-lookup sites), documentation and loopback addresses, hashes of unmodified public tools (XMRig, lyrebird), known-good digests, and keys or selectors that look like hashes.
- **Keep the attacker's own pieces of a shared service:** the specific webhook URL, Telegram bot and chat IDs, a tunnel subdomain, a Dropbox share link.
- **Undo defanging** in `value` (`hxxps[:]//a[.]b` becomes `https://a.b`).
- **One record per value per article.** A value repeated in a table, a list and a hunting query is one IoC.

## Current focus: hashes, IPs and domains

Decided 2026-12-08: the extractor is built and scored on **MD5, SHA-1 and SHA-256 hashes, IPv4 addresses and domains** first. Each IoC record has `"in_focus": true` for these types.

- **In focus:** 266 of the 384 IoCs (138 SHA-256, 61 IPv4, 59 domains, 5 SHA-1, 3 MD5), plus 13 linked Talos IoCs (11 SHA-256, 2 IPv4).
- **Scoring for now:** count only `in_focus` IoCs as expected results. Out-of-focus IoCs (URLs, packages, wallets and so on) are neither rewarded nor penalised, with one exception below.
- **Look-alikes still count against the extractor.** Records with a `looks_like` field (15 git commits and 1 git blob that look like SHA-1, 5 Docker digests and 1 key fingerprint that look like SHA-256) must not be returned as hashes, and neither may any `excluded_lookalikes` value.
- **URLs:** not in focus, but the attacker-controlled host of a URL is usually labeled as a domain as well, so the domain is still expected.
- The other types stay in the labels so they can be brought into focus later without relabeling.

## Scope of v1

In scope: IPs, CIDR ranges, domains, URLs, file hashes (MD5, SHA-1, SHA-256), package names and versions, crypto addresses and contracts, git commit and blob IDs, Docker digests, email addresses, user agents, Telegram IDs, tokens, certificate and key fingerprints.

Out of scope for v1, even when listed as IoCs: file paths, registry keys, mutexes, branch names and patterns, commit messages, script markers, account names, repository names, and short (7 to 8 character) commit IDs. A later version can add them.

Left out of the set: Elastic's KREMLIN report (80+ indicators across prose, blockchain tables and a separate download), which is too large to label reliably as one case. It is a good stress test for later.

## What labeling showed

These go beyond the Phase 1 findings and matter for the extractor:

1. **Cloudflare email protection hides values.** Step Security and ISC SANS pages replace anything shaped like `name@domain` with "[email protected]". That includes npm `package@version` strings and attacker email addresses. The real value is in the HTML's `data-cfemail` attribute and can be decoded, so the collector must decode it before extracting text.
2. **Keys and constants look like hashes.** 64-character AES keys, an HMAC key, XOR masks, and 32-character key fragments match SHA-256 and MD5 patterns (Apex Accelerator, REVSTEALER, MIOU).
3. **Git commit IDs look like SHA-1 hashes.** Both are 40 hex characters; only the surrounding words tell them apart.
4. **Good and bad values sit side by side.** A known-good Docker digest next to infected ones (WPPConnect), hashes of public tools next to malware (SANSAR), version numbers that look like IPs (UAT-10147).
5. **Defanging varies even within one page:** `hxxps[:]//a[.]b`, `https://a[.]b`, `37.122.150[.]15` (last dot only), `http[s:]//`, `[@]` in emails, and plain values.
6. **IoCs live in many places:** tables with a role column, bulleted lists, prose, JSON and code excerpts, configuration dumps, hunting queries, YARA metadata, and Base64 strings.
7. **Supply-chain reports dominate.** Step Security and Elastic contribute many non-network indicators (packages, commits, digests, wallets) that a classic IP/domain/hash extractor would miss.
8. **The same indicators appear in two stories.** PolinRider and AccuraSoftHire share a wallet and five IPs, which is what story-level deduplication and corroboration (Case 3) need to handle.
9. **TTPs are mostly prose.** Only 7 of 30 articles state ATT&CK IDs (Microsoft and Elastic, plus NVISO as YARA tags). Mapping behavior to ATT&CK (Case 2) will mostly mean reading prose.

## Corrections

- **2026-12-08 (v1.1):** four IoCs added after the first extractor run showed they had been missed while labeling: `failproxy.space` and `nailproxy.space` (MIOU; the article says to block them, only their `api.` subdomains had been labeled), `193.32.204.199` (WFX Phantom; GhostAction's collection server), and `betelgoldap.pl` (backdoored PHP obfuscator; host of the webshell URL that was already labeled). Totals went from 380 to 384 IoCs, 262 to 266 in focus.

## Rebuilding

From this folder:

```bash
python tools/fetch.py
```

```bash
python tools/build.py
```

`fetch.py` re-downloads the candidate articles into `articles/` (needs `trafilatura`). `build.py` turns the specs in `tools/specs/` into `labels/`. Pages change over time, so a fresh fetch can break context matching; the saved copies are the reference.
