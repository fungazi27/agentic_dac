# Agentic DaC

A detection engineering AI agent. It researches a threat actor, builds a sourced threat profile, turns it into detection rules, and takes those rules through a detection-as-code process (test, validate, document) before submitting them for **human approval**. The agent never deploys anything itself.

> **Status:** Release 1, Case 1 (collection and IoC extraction) has a working first version: a collector, an IoC extractor for hashes, IPv4 addresses and domains, and a scoring script. Next for Case 1: scoring on articles the rules were not tuned on. The research agent itself is not built yet.

## How it works

```
cyber-intel-feed  ──►  research agent  ──►  sourced threat profile
 (daily articles)       (actor name in)      (TTPs, IoCs, context; every claim sourced)
                                                     │
                                                     ▼
   human approval  ◄──  approval package  ◄──  detection-as-code pipeline
   (person decides,                            (write rule, test in a temporary lab,
    approved pipeline deploys)                  validate, document, tear lab down)
```

## Repository layout

```
Agentic DaC/
├── pipeline/
│   └── case1/              # Case 1: collector, IoC extractor, article ledger, scoring
├── research/
│   └── phase1/             # Phase 1 research data and scripts
│       └── testset/        # 30 labeled articles for scoring the extractor
└── sources/
    └── cyber-intel-feed/   # git submodule: daily security-news collector (input to the agent)
```

- **[pipeline/](pipeline/README.md):** the agent's code, one folder per case. Setup, commands and known limits are in its README.
- **[research/phase1/](research/phase1/README.md):** what the input data looks like (feed health, article sample, data-quality findings) and the [labeled test set](research/phase1/testset/README.md).

`cyber-intel-feed` is its own repository ([fungazi27/cyber-intel-feed](https://github.com/fungazi27/cyber-intel-feed)), included here as a submodule. It reads RSS feeds from security blogs and vendors, filters them by keyword, and shows the latest articles on a small web page.

## Getting started

Clone with the submodule:

```bash
git clone --recurse-submodules git@github.com:fungazi27/agentic_dac.git
```

If you already cloned without it:

```bash
git submodule update --init
```

Then set up and run the feed app:

```bash
cd "agentic_dac/Agentic DaC/sources/cyber-intel-feed"
```

```bash
python3 -m venv backend/cti_feed && backend/cti_feed/bin/pip install -r backend/requirements.txt
```

```bash
(cd frontend && npm install)
```

```bash
./scripts/run_local.sh
```

Open http://localhost:5173. Requirements: Python 3.12+, Node.js 20.19+.

## Roadmap

| Release | Case | Milestone | Status |
| --- | --- | --- | --- |
| 1. Foundations | 1 | Collection and IoC extraction | Done (rules scored on two held-out sets; optional model step built, not yet scored) |
| | 2 | TTP extraction and ATT&CK mapping | Scope agreed; labeled test sets done (research/case2) |
| | 3 | Deduplication, source trust, evidence store | Story grouping and evidence store built (pipeline/case3); model judge for borderline pairs not built yet |
| 2. Research agent | 4 | Agent loop: actor name to sourced profile | Not started |
| | 5 | Guardrails and evaluation | Not started |
| 3. Detection as code to approval | 6 | Detection candidates from a profile | Not started |
| | 7 | Detection-as-code pipeline | Free stages built (pipeline/case7); Sigma rules converted to Splunk; lab stage and CI not built yet |
| | 8 | Agent through the pipeline to human approval | Not started |

## Milestones so far

| Date | Milestone |
| --- | --- |
| 2026-04 | cyber-intel-feed app built (RSS collector and web page) |
| 2026-12-03 | Project defined: goal, roadmap of 3 releases and 8 cases, decision log, guardrails. Feed app added as a submodule; npm vulnerabilities fixed |
| 2026-12-04 | Phase 1 research: all 177 feeds pulled, 50 articles sampled, data-quality findings recorded |
| 2026-12-07 | Feed app keeps every post from the last 7 days; feed list cleaned from 177 to 119 feeds |
| 2026-12-08 | Labeled test set: 30 articles, 384 IoCs, 75 look-alikes |
| 2026-12-10 | Case 1 extractor, collector, ledger and scoring merged |

Decisions and findings are in the project's Notion workspace (Decision Log, Data Quality Findings, Roadmap).

## Guardrails

- The agent never holds production deploy rights. A person approves; the approved pipeline deploys.
- Scraped web content is untrusted. It cannot steer which tools run or what gets deployed.
- A rule is never validated only against the article that inspired it.
- Lab environments use a dedicated least-privilege account, an automatic teardown timer, and a spending cap, and are torn down on every run, including failures.
- Every agent action is logged and attributable.

## Out of scope

- Autonomous deployment to production
- Tuning or maintaining existing production detections (a separate project)
