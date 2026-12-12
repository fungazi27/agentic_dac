# Case 2: attacker behaviors mapped to MITRE ATT&CK

These are the labeled test sets for Case 2: reading a threat-intel article and
listing the ATT&CK techniques that the attacker it describes used. The labels
were written blind, by reading each article in full before any extractor existed.

## Scope (decided 2026-12-12)

- **What counts:** behavior that this article's attacker, or its malware, performed
  or is able to perform.
- **What doesn't count:** defender advice, detection rules, hypotheticals ("an attacker
  could…"), and other actors that are only mentioned for comparison or attribution.
- **Framework:** ATT&CK Enterprise only, pinned at **v20.1**. Behavior that only fits
  ICS or Mobile is not labeled. The Danfoss article is the main example.
- **Granularity:** the sub-technique when the text supports it, otherwise the parent.
- **Scoring:**
  - Scored at technique level. Sub-technique accuracy is reported separately.
  - Target: 90% precision, 80% recall.
  - A behavior whose evidence quote is not in the article verbatim counts as wrong.

## Label scheme

Each label file `labels/<id>.json` has two lists:

- **`behaviors`**: the techniques the extractor should find. Each one has a
  confidence and at least one verbatim quote.
  - `high`: the ID is stated in the article, or the behavior is named in the
    technique's own terms.
  - `medium`: the behavior is clearly described but not named.
  - `low`: weakly stated. Not used so far.
- **`acceptable`**: techniques that are not wrong if returned but are not required
  for recall. Examples are implied steps, reasonable alternative mappings, parents of
  labeled sub-techniques, and behavior the article hedges ("likely", "possibly linked").
  These count as neutral when scoring.

## Sets

| Set | Articles | With behavior | Labeled techniques | Acceptable |
|---|---|---|---|---|
| main | 15 | 12 | 224 | 148 |
| holdout | 15 | 12 | 206 | 134 |

- **Main set:** articles from the Case 1 test set
  (`research/phase1/testset/articles/text/`).
- **Held-out set:** articles from the Case 1 held-out sets v1 and v2
  (`research/phase1/holdout*/articles/text/`).
- **Articles with no attacker behavior:** each set has three (a vulnerability
  advisory, product or vendor news, a detection write-up). Their correct answer is
  an empty list, so they test false positives.
- **Rule:** don't tune against the held-out set. Score it once per method, the same
  way as in Case 1.

## Files

- `attack/techniques.tsv`: every Enterprise v20.1 technique, with id, name,
  tactics and status (706 active, 149 revoked, 12 deprecated).
- `attack/revoked_by.json`: maps each revoked ID to its replacement.
  - v20 retired T1562 Impair Defenses. Most of it moved to T1685–T1690.
  - The raw STIX bundle (`attack/enterprise-attack-20.1.json`, 55 MB) is gitignored.
    It can be downloaded again from mitre-attack/attack-stix-data.
- `tools/specs.py`: the labels, as `ARTICLE(...)`, `B(...)` and `A(...)` entries.
- `tools/build.py`: checks the specs and writes `labels/`. It fails when:
  - a technique is missing, revoked or deprecated (labeled or acceptable);
  - a technique is listed twice, or is both labeled and acceptable;
  - a behavior has no quote, or a quote is not in the article.

  Quotes are compared after normalizing quote marks, dashes and whitespace, and
  ignoring case.

Rebuild:

```bash
cd "Agentic DaC/research/case2" && python3 tools/build.py
```

## Notes for scoring

- **Stated IDs:** seven articles name ATT&CK IDs in their own text, usually in a
  closing table, and those IDs are labeled `high`. The article's table counts as
  evidence even when the body doesn't describe the step (SANSAR's T1611, for
  example).
  - A code check that reads stated IDs would get these almost for free, so report
    recall with and without them.
- **IDs written in other forms:** the ZQAgent YARA tags write sub-techniques as
  `T1071_001`. A plain `T####.###` regex misses them.
- **Detection write-ups:** `7839b73b78` lists GitHub detection coverage, which is
  defender content. Its correct answer is empty.
- **Multi-actor articles:**
  - `4eda8a6978` covers UAC-0099 handing access to Sandworm, and both are labeled.
  - `29de21c8d6` covers eight related intrusions, and its labels follow the
    article's own technique list.
- **Revoked IDs:** an older-version ID that v20.1 revoked (for example T1562.001)
  should be mapped through `revoked_by.json` before scoring. Don't count it wrong
  just for using the old ID.

## Spot-check (for the user, about 5 articles)

These five were picked to cover the hardest judgment calls:

| Article | Set | Why |
|---|---|---|
| `eb9de4818a` Retadup / CoffeeLoader | holdout | No IDs in the text; every label is inferred from description |
| `9327bd5edc` Gorbag | holdout | ATT&CK table plus body evidence; T1059 stated but labeled as T1059.001 |
| `32fe209d75` Danfoss refrigeration | holdout | Mostly ICS impact; only one enterprise behavior labeled |
| `0bc0d6cc25` PolinRider | main | Supply chain through pull requests; later stages come from victim reports |
| `29de21c8d6` AI-assisted Linux intrusions | main | 26 stated IDs across eight intrusions |

To review them:

1. Make one page per article, with its labels, quotes and acceptable entries:

   ```bash
   cd "Agentic DaC/research/case2" && python3 tools/spotcheck.py
   ```

   This writes `research/case2/spotcheck/<id>.md` (local only, not in git).
2. Open each page. It links the saved article text, under
   `research/phase1/{testset,holdout}/articles/text/<id>.txt`, and the original URL.
3. Record any change in `tools/specs.py`, then rerun `python3 tools/build.py`.

For each one, check:

- whether anything labeled shouldn't be;
- whether a clear behavior is missing;
- whether any `acceptable` entry should really be a label, or be dropped.
