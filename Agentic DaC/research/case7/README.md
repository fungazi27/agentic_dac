# Case 7: the detection-as-code pipeline

**Status:** design approved 2026-12-16 (Decision Log, 2026-12-16 rows). Nothing built yet.

## Goal

A pipeline that takes a detection rule and either passes it to a person for approval
with everything they need to decide, or blocks it with a clear reason. A rule cannot
reach approval without passing every check (Goal, success criteria).

Case 7 is built and measured on its own, with rules written by hand. Case 6 (the agent
writing candidate rules) and Case 8 (the agent taking them through this pipeline) come
later and reuse it unchanged.

## What Case 7 starts from

- **The guardrails:**
  - The agent never holds deploy rights.
  - A rule is never validated only against the article that inspired it.
  - Labs run in a dedicated least-privilege account, with a teardown timer and a
    spending cap, and are torn down on every run, including failures.
  - Every action is logged.
- **Case 2:** a pinned ATT&CK copy (`research/case2/attack/techniques.tsv`) for checking
  technique IDs.
- **Case 3:** the evidence store. Every claim has its sources, its stories and a
  confidence, so a rule can cite the claims it detects, and the approval package can
  show how well supported each one is.
- **Nothing in the repo yet:** no rules, no CI.

## Decisions

### 1. Rule format: Sigma

Rules are written in [Sigma](https://github.com/SigmaHQ/sigma), the open YAML format
for log detections, and converted to each target query language by
[pySigma](https://github.com/SigmaHQ/pySigma) backends.

- **Why Sigma:**
  - One rule serves any SIEM, so the pipeline isn't tied to one vendor.
  - It's the format most public detections are shared in (SigmaHQ has thousands),
    which gives reference rules and test data.
  - It's plain YAML, so diffs are readable in review.
- **What it can't do:** some detections need a SIEM's own language (correlations
  across many events, statistics). Sigma correlation rules cover part of that. Rules
  written in a native language are left out of scope until a real case needs one.

Rules live in `detections/` in this repo, one file per rule.

### 2. The stages

Every rule goes through the same stages in order. The first failure stops the run,
and the report says which check failed and why.

| # | Stage | Checks | Cost |
|---|---|---|---|
| 1 | **Lint** | Valid Sigma (pySigma's validators); required fields present: id, title, status, level, ATT&CK tags, `falsepositives`, references | Free |
| 2 | **Metadata** | Every ATT&CK tag exists and is active in the pinned ATT&CK. Every cited evidence claim exists in the Case 3 store, and is medium confidence or better | Free |
| 3 | **Convert** | The rule converts on every target backend without errors or warnings | Free |
| 4 | **Unit test** | Runs the rule on its own test events. Every positive event must match; every negative event must not | Free |
| 5 | **False-positive check** | Runs the rule on a benign event set. Matches above a set limit fail the rule | Free |
| 6 | **Lab test** | Runs the attack behavior in a throwaway environment, collects the real logs, and checks that the rule fires on them | Paid (later) |
| 7 | **Document** | Writes the rule's page: what it detects, why, the evidence trail with confidence, tests, known gaps | Free |
| 8 | **Approval package** | Bundles the rule, converted queries, all results and the docs for the reviewer | Free |

Stages 1–5, 7 and 8 run locally and in CI with no cloud account. Stage 6 is designed
here but built later, once the lab's cloud (AWS or Azure) is chosen.

### 3. Target SIEM: Splunk

Stage 3 converts every rule to Splunk SPL with the pySigma Splunk backend. Other
targets can be added later as another backend; the rules don't change.

### 4. How rules are tested without a SIEM

Stages 4 and 5 need to run a rule against events. The proposal is to avoid running a
SIEM for this:

- pySigma has a SQLite backend. A test loads the JSON events into an in-memory
  SQLite table, converts the rule to SQL, and runs it.
- This is quick, works in CI, and gives the same answer every time.
- **Risk:** a rule can pass in SQLite and behave differently in a real SIEM (field
  mappings, case rules, wildcards). Stage 3 still converts for the real targets, and
  stage 6 tests in real conditions. The gap is listed in every approval package.

### 5. Test data and the "not only the inspiring article" rule

- **Positive events** (must match): each rule needs at least two, and at least one must
  come from somewhere other than the article that inspired the rule. Accepted sources:
  - a public attack dataset (for example OTRF Security-Datasets or EVTX-ATTACK-SAMPLES)
  - a lab run (stage 6)
  - an event written by hand from a *different* report of the same technique
- **Negative events** (must not match): each rule needs at least one near miss, such as
  the same tool used for a normal purpose.
- **Every test event records where it came from.** The metadata stage fails a rule
  whose positives all trace back to its own inspiring article.
- **Benign set** for stage 5: a fixed set of normal activity logs from a public dataset,
  pinned by version. The match limit starts at zero for high and critical rules.

### 6. Approval and deployment

- **Approval is a pull request review.** The pipeline runs in CI on every pull request
  that changes `detections/`, and posts the approval package as the PR's report. A
  person reviews it and merges, or rejects it.
- **Deployment is out of scope for Case 7.** Merging means "approved", nothing more.
  The pipeline holds no SIEM credentials. A deploy job, run by a person, comes later.
- **The agent (Case 8) can open PRs but can't merge.** That needs branch protection on
  `main` requiring a human review. Gabriel will turn on required reviews for `main`
  before Case 8.

### 7. Measuring the pipeline

The pipeline is measured on whether it stops bad rules and passes good ones. A test set
of about 20 rules:

- **Good rules:** about 8, written by hand from Case 3 stories (for example the
  NemesIIS IIS exploitation, PolinRider's hidden VS Code task, Mops Stealer reading
  `~/.claude`), each with proper tests.
- **Broken rules:** about 12, each with one known defect:
  - invalid YAML or Sigma
  - a missing required field
  - a revoked or invented ATT&CK ID
  - a field name the targets don't have
  - a test event that doesn't actually match
  - a rule so broad it matches the benign set
  - positives that all come from the inspiring article
  - an evidence claim that's low confidence or doesn't exist

**Target:** every broken rule blocked, at the stage meant to catch it. No good rule
blocked. Each broken rule records which stage should stop it, so a defect caught at the
wrong stage still counts as a finding.

### 8. Logging

Each run writes a JSON log: rule, commit, every stage with its result and timing, tool
versions. The approval package links it.

### 9. Layout

```
Agentic DaC/
├── detections/
│   ├── rules/<rule>.yml          # Sigma rules
│   └── tests/<rule>/             # positive/ and negative/ events, each with a source note
├── pipeline/case7/
│   ├── run.py                    # runs the stages for one rule or all changed rules
│   ├── stages/                   # one module per stage
│   └── results/                  # run logs and packages (gitignored)
└── research/case7/
    ├── README.md                 # this design
    └── testset/                  # the ~20 good and broken rules for measuring the pipeline
```

New dependencies: `pySigma`, `sigma-cli`, and backends for SQLite and Splunk. Versions are pinned.

## Out of scope for Case 7

- Writing rules from a threat profile (Case 6).
- The agent running the pipeline (Case 8).
- Deploying to any SIEM.
- Rules in a SIEM's native language.
- Tuning existing production detections (separate project).

## Answers to the design questions (2026-12-16)

1. **Target SIEM:** Splunk only for now.
2. **Lab:** most likely AWS or Azure, decided later. Stages 1–5, 7 and 8 are built
   first; stage 6 waits for that choice.
3. **Branch protection:** yes. Gabriel turns on required reviews for `main` before Case 8.
4. **Public rules as test data:** downloaded at a pinned SigmaHQ commit when the tests
   run, not copied into the repo. SigmaHQ rules are under the Detection Rule License 1.1,
   which requires keeping the author, a link and the license when the rules are shared;
   downloading means this public repo shares nothing. The pinned commit keeps results
   the same from run to run.
