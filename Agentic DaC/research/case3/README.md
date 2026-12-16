# Case 3: story grouping, source trust and the evidence store

**Status:** design decided 2026-12-14 (Decision Log, 2026-12-14 rows). Grouping
test sets labeled; source tiers drafted for review. Free-signal grouping and the
evidence store built (`pipeline/case3/`). Case 2 claims are stated IDs only until
the model step is scored.

## Goal

One store where every claim has a source, a date and a confidence, and where the
same story retold by many sites does not count as many confirmations.

Case 4's agent reads its actor profiles from this store, so Case 3 decides what
"well supported" means before any agent exists.

## What Case 3 starts from

- **Case 1** writes articles and IoCs to the ledger (`pipeline/case1/data/case1.db`).
  Each article has its URL, source, date, text and content hash, and an empty
  `story_id` column that was left for this case (Decision Log 2026-12-08).
- **Case 2** returns techniques with quotes but stores nothing yet.
- **Decision Log 2026-12-08:** corroboration counts independent stories, not posts.
  Group by meaning, not URL, title or CVE. Exact and title matching found almost
  nothing, yet one story appeared 14 times from 11 sources in one week.
- **A real example:** the NemesIIS run found 20 articles about one Microsoft IIS
  campaign, from Talos, Elastic, Rapid7, SANS, news sites and others.

## Decisions

### 1. Terms

| Term | Meaning |
|---|---|
| Article | One post at one URL. Already in the ledger |
| Story | One real-world event or piece of research, however many articles retell it |
| Claim | One fact extracted from an article: an IoC, a technique, or (later) a CVE or actor name tied to the story |
| Origin | The article in a story that first reported a claim. Usually the research write-up |
| Echo | A later article in the same story repeating a claim it did not add |

### 2. What counts as corroboration

- A claim's support is the **number of distinct stories** that report it, never the
  number of articles.
- Inside one story, repeating a claim adds nothing. A later article in the same story
  that **adds** a claim the origin didn't have (say, new IoCs from a second vendor's
  telemetry) becomes that claim's origin.
- Each claim keeps every article that reported it, so the trail stays visible, but only
  stories count toward confidence.

### 3. Story grouping method

Free methods first, a model only for the cases they can't settle. This is the same
pattern as Case 1.

1. **Candidate pairs:** two articles at most 14 days apart.
2. **Signals:**
   - shared rare entities: the same IoC, CVE, or malware or actor name
   - text similarity: TF-IDF cosine on title plus body, computed in plain Python
     with no new dependency
3. **Rule:** group a pair when a rare entity is shared, or when the similarity is
   above a threshold tuned on the main set. Groups are then the connected sets of
   pairs. A shared tool or framework name (ARTEX, Cairn) is not enough on its own:
   labeling found several separate stories about the same tool.
4. **Later, only if needed:** a model judges the borderline pairs. That waits for API
   billing and a measured gap, and it is not part of the first build.

Embeddings were considered. They need either a model API or a local embedding model,
and the free signals should be measured first.

### 4. Test sets for grouping

Both sets come from the Case 1 ledger, by publish date. `tools/build.py` reads them
and writes `labels/<set>.json`. The main set's Nov 23–30 articles (120) come from the
2026-12-04 pull of every feed (`research/phase1/data/feeds_raw.json`), collected into
the ledger on 2026-12-14. Dec 1–7 alone had only 3 same-story pairs.

| Set | Published | Articles | Labeled stories (2+ articles or borderline) | Same-story pairs | All pairs |
|---|---|---|---|---|---|
| main | 2026-11-23 to 12-07 | 183 | 23 | 12 | 16,653 |
| holdout | 2026-12-08 to 12-10 | 77 | 6 | 149 | 2,926 |

- **Labels:** Claude grouped both sets blind, before any grouping code, by reading each
  article's title and opening and more of the text where needed. Gabriel spot-checks
  about 3 groups and 3 articles left on their own.
- **Label format** (`tools/specs.py`):
  - `STORY(...)`: the articles that must be grouped, plus `maybe` members whose pairs
    are neutral.
  - `RELATED(...)`: two stories close enough that grouping them isn't wrong. Every pair
    across them is neutral. Examples: NemesIIS and the Patch Tuesday that fixed it, or
    two parts of one blog series.
  - `ROUNDUP(...)`: a weekly digest. Every pair with it is neutral.
- **Scoring:** pairwise. For every pair of articles, are they in the same story or not?
- **Labeling found:**
  - **The main set is still small on same-story pairs** (12), even with Nov 23–30 added.
    Its value is in hard negatives: five separate ARTEX stories (NVISO, Microsoft, two
    from Aikido, Onyphe) share a tool name but are different research. Grouping on a
    shared tool name alone would merge them wrongly.
  - **The held-out set is dominated by NemesIIS.** That one story gives 120 of its 149
    same-story pairs, so the score is also reported per story.
  - **Feed text from Malwarebytes starts with page CSS**, which would distort text
    similarity. Fixed in the Case 1 collector, and stripped when grouping reads older texts.
  - **One label fixed after the first grouping run (main set only):** StepSecurity's
    PolinRider and AccuraSoftHire posts were labeled unrelated, but the PolinRider post says
    the same operator runs both and lists the same server IPs. They are now RELATED.

### 5. Target

- **Recall 90%, precision 85%** (pairwise), on the held-out set.
- **Why recall is higher:** a missed grouping lets echoes count as independent
  confirmations, which is the failure this case exists to stop. A wrong merge only
  understates support, which is safer.

### 6. Source trust

A hand-set table, one row per feed, each with a reason:

| Tier | Meaning | Examples |
|---|---|---|
| 1, primary | Publishes its own research, telemetry or advisories | Talos, Elastic, Microsoft, Rapid7, government CERTs |
| 2, reporting | Reports on others' research, sometimes with its own sourcing | Dark Reading, Ars Technica, Krebs |
| 3, other | Opinion, aggregation, vendor marketing | Everything else until reviewed |

Trust is used in two places:
- choosing the origin when two articles in a story could both be it
- capping confidence: a claim seen only in tier 3 sources can't be high confidence

Measured trust (for example, Case 1 precision per source) can replace hand tiers later,
once there's enough data.

### 7. Claim confidence

Kept as three named levels, with rules rather than a numeric formula, so every
level can be explained:

| Level | Rule |
|---|---|
| High | Extracted with high confidence from a tier 1 origin, or found in 2+ independent stories |
| Medium | One story, a tier 1 or tier 2 origin, extraction confidence medium or better |
| Low | Everything else, including any claim seen only in tier 3 sources |

### 8. Store layout

A new SQLite database for Case 3 (`pipeline/case3/data/evidence.db`). It reads the
Case 1 ledger and doesn't change it, apart from filling `story_id`.

| Table | One row per | Key fields |
|---|---|---|
| `stories` | story | id, title, first and last seen dates, origin article |
| `story_articles` | article in a story | story id, article URL, how it was grouped (entity or similarity, with the score) |
| `claims` | distinct fact | id, type (ioc, technique), value, name |
| `claim_evidence` | claim in an article | claim id, article URL, story id, quote, extraction method and confidence, article date, source |
| `sources` | feed | name, tier, reason |

A claim's confidence and support count are computed from these tables when read,
not stored, so they can't go stale when a new article arrives.

## Out of scope for Case 3

- **Actor and malware names as claims.** Case 2 doesn't extract them yet. Case 4
  needs them, so they're the first thing to add after this.
- **A model judge for grouping.** Only if the free signals miss the target.
- **Re-checking claims against live pages.** The URL is kept so it can be done later.

## Answers to the design questions (2026-12-14)

1. **Window:** 14 days, revisited if follow-up reports months later matter.
2. **Source tiers:** Claude drafted them in `source_tiers.tsv` (43 sources in the two
   sets), each with a reason. Gabriel edits.
3. **Case 2 output:** written to the store now from stated IDs, and refreshed when
   the model step is scored.

## Spot-check result (2026-12-16)

Gabriel reviewed 3 groups (NemesIIS, December Patch Tuesday, Cairn zero-day) and
3 single articles (Gartner Email Security MQ, Microsoft ARTEX analysis, DoorDash) in
Notion.

- **No grouping label was disputed.** He confirmed Patch Tuesday (including the
  Malwarebytes post), that nothing outside the Cairn group belongs in it, and that
  DoorDash is its own story. The grouping labels stand, and so do the scores.
- **One held-out change, noted and not re-scored:** the SANS Cloudflare GraphQL diary
  (`f012440ab6`) is a `maybe` in the NemesIIS group; he judged it doesn't belong ("just
  says how to use GraphQL"). Changing it would mean re-scoring the held-out set, which
  is scored only once, so the label is left as it is.
- **A different signal came out of it.** Most of his notes rated each article's use
  for detection work rather than its story: "advisory only, nothing to use for
  detections" versus "has IoCs and techniques" or "links to repos with queries". In
  the 16-article NemesIIS group, 7 were useful, 2 maybe and 7 advisory-only. Grouping
  doesn't capture this. An "actionable for detection" mark per article (IoCs, TTPs,
  queries or rules, versus advisory or news) could help Case 4 and Case 6 pick
  sources. It is noted here as an idea, not built.
