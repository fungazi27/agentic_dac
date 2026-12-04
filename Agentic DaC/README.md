# Agentic DaC

A detection engineering AI agent. It researches a threat actor, builds a sourced threat profile, turns it into detection rules, and takes those rules through a detection-as-code process (test, validate, document) before submitting them for **human approval**. The agent never deploys anything itself.

> **Status:** early. Release 1, Case 1 (collection and IoC extraction) is in progress. The input app is working; the agent itself is not built yet.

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
└── sources/
    └── cyber-intel-feed/   # git submodule: daily security-news collector (input to the agent)
```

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
| 1. Foundations | 1 | Collection and IoC extraction | In progress |
| | 2 | TTP extraction and ATT&CK mapping | Not started |
| | 3 | Deduplication, source trust, evidence store | Not started |
| 2. Research agent | 4 | Agent loop: actor name to sourced profile | Not started |
| | 5 | Guardrails and evaluation | Not started |
| 3. Detection as code to approval | 6 | Detection candidates from a profile | Not started |
| | 7 | Detection-as-code pipeline | Not started |
| | 8 | Agent through the pipeline to human approval | Not started |

## Guardrails

- The agent never holds production deploy rights. A person approves; the approved pipeline deploys.
- Scraped web content is untrusted. It cannot steer which tools run or what gets deployed.
- A rule is never validated only against the article that inspired it.
- Lab environments use a dedicated least-privilege account, an automatic teardown timer, and a spending cap, and are torn down on every run, including failures.
- Every agent action is logged and attributable.

## Out of scope

- Autonomous deployment to production
- Tuning or maintaining existing production detections (a separate project)
