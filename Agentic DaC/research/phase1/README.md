# Phase 1: Collection and IoC extraction (Validate)

Raw data and scripts behind the Phase 1 findings in Notion (Article Feed Sources, Article Collection Log, Data Quality Findings; candidate additional sources are in Threat Intel Sources (Candidates)). Collected on 2026-12-04 in a single pull.

## Data (`data/`)

| File | What it is |
| --- | --- |
| `feeds_raw.json` | Every feed in `feeds.opml` pulled once: HTTP status, errors, and every entry (title, link, dates, summary, full text when the feed includes it). 52 MB. |
| `app_output_2026-12-04.json` | What the cyber-intel-feed app produced that day (`latest_cyber_news.json`). |
| `app_links.json` | The app's links only (source, title, URL, date). |
| `rates.json` | Per-feed post counts and last post date. |
| `articles/sample_results.json` | Fetch result, word count and indicator counts for the 50 sampled articles. |
| `articles/html/` | Raw HTML of each sampled article, named by a hash of its URL (`key` in `sample_results.json`). |
| `articles/text/` | Cleaned article text extracted from that HTML. |
| `notion_source_table.md`, `notion_log_table.md` | The tables as written to Notion. |

The 6 threat reports in the Collection Log were read but their HTML was not saved.

`feeds_raw.json`, `articles/html/` and `articles/text/` are excluded from git (see `.gitignore`): they are large or are full copies of other sites' published articles. They stay on the local machine and the scripts can recreate them.

## Case 1 test set (`testset/`)

30 labeled articles for measuring the Case 1 IoC extractor, with the rules used and what labeling showed. See `testset/README.md`.

## Scripts (`scripts/`)

Run in this order. `pull_feeds.py` needs `feedparser` (the cyber-intel-feed venv has it); the fetch scripts need `trafilatura`.

```bash
python scripts/pull_feeds.py ../../sources/cyber-intel-feed/backend/feeds.opml data/feeds_raw.json
```

```bash
python scripts/analyze.py data/feeds_raw.json ../../sources/cyber-intel-feed/frontend/public/latest_cyber_news.json data/app_links.json data/rates.json
```

```bash
python scripts/fetch_sample.py data/feeds_raw.json data/articles 50
```

```bash
python scripts/threat_sample.py data/feeds_raw.json
```

`build_notion.py` rebuilds the two Notion tables. It reads its inputs from the folder it is run in, so run it from `data/`.

Fetching waits 3 seconds between requests to the same site. Respect each site's terms and rate limits when re-running.
