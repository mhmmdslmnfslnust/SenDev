# Architecture: Secure CI/CD Pipeline

## Goal

Build a CI/CD pipeline that automatically analyzes every build for
multiple classes of software-supply-chain and application-security risk,
scores that risk with a rule-based engine blended with a machine-learning
classifier, and applies one of four mitigation strategies -- the same
"classify, then act" shape as a rule+ML Web Application Firewall, applied
to the pipeline instead of to HTTP traffic.

```
                                  push / PR
                                      |
          +--------------+-----------+-----------+--------------+
          v              v            v           v              v
   scan-secrets    scan-sast   scan-dependencies  scan-container  scan-workflow
   (gitleaks)       (Semgrep)    (pip-audit)      (Trivy image+   (zizmor on the
                                                     config)        workflow YAML
                                                                     itself)
          |              |            |                 |              |
          +--------------+-----------+-----------------+--------------+
                                      |  (5 parallel jobs -> 5 JSON artifacts)
                                      v
                         +-------------------------+
                         |   aggregate (job)       |  collectors -> Finding objects
                         |   engine/run_engine.py  |  + custom manifest rules (blocklist / typosquat)
                         |                         |  -> rules.rule_score()        (deterministic)
                         |                         |  -> ml_model.predict_probability()  (learned)
                         |                         |  -> strategy.decide()          (final call)
                         +------------+------------+
                                      |
          +---------------------------+-----------------------------+
          |              |              |                             |
          v              v              v                             v
        BLOCK       QUARANTINE   AUTO_REMEDIATE              ACCEPT_WARN / ACCEPT_CLEAN
      (fail job)    (GitHub      (apply version              (log + continue)
                     Environment  bump, open PR)
                     manual
                     approval)
                                      |
                                      v
                         +-------------------------+
                         |     publish-dashboard    |  regenerates a static site from data/runs/*.json
                         |     (runs every time)     |  and deploys it to GitHub Pages
                         +-------------------------+
```

The five scanners run as **separate, parallel jobs** rather than sequential
steps in one job, specifically to cut wall-clock latency -- GitHub Actions
only parallelizes at the job level, never across steps within one job.
See `docs/CASE_STUDY.md` ("Is it fast enough?") for the measurement behind
this change; it was not the original design.

## Why this shape

The reference project this parallels (an ML + rule-based WAF) had three
moving parts: a feature/signature extractor over HTTP requests, a
classifier that scored "attack vs. benign", and an enforcement layer that
picked a mitigation (block / allow / flag). This project keeps exactly
that separation, with the unit of analysis changed from an HTTP request to
a pipeline run:

| WAF concept | This project's equivalent |
|---|---|
| HTTP request | A pipeline run (one commit/PR) |
| Signature rules (regex on requests) | `engine/rules.py` - severity/category weighting + a typosquat/blocklist check on the dependency manifest |
| ML classifier over request features | `engine/ml_model.py` - a RandomForest over aggregate finding features (`engine/features.py`), trained in `engine/train_model.py` |
| Block / allow / log | `engine/strategy.py` - `BLOCK` / `QUARANTINE` / `AUTO_REMEDIATE` / `ACCEPT_WARN` / `ACCEPT_CLEAN` |
| WAF dashboard of blocked requests | `dashboard/` - static site showing every run's decision and rationale |

## Components

### Sample target application (`app/`)
A small Flask service that stands in for "the thing being shipped" so the
scanners have real, current code and a real container image to analyze on
every push. It intentionally contains:
- A textbook SQL-injection flaw (`app/legacy_search.py`) for Semgrep to catch.
- Several outdated, CVE-bearing (but still mutually installable) pinned
  dependencies in `app/requirements.txt` for pip-audit to catch.
- A `Dockerfile` with an older base image and no non-root `USER`, for
  Trivy's image/config scan to catch.

The workflow file itself (`.github/workflows/secure-pipeline.yml`) is a
sixth, self-referential target: `engine/collectors/zizmor.py` feeds its
findings into the same `Finding`/scoring pipeline as everything else, so
the pipeline's own configuration is scanned the same way the app it
builds is. See `docs/CASE_STUDY.md` for why this was added.

### Collectors (`engine/collectors/`)
One module per tool. Each turns that tool's own JSON dialect into the
shared `Finding` dataclass (`engine/schema.py`): `tool`, `category`,
`severity`, `rule_id`, `title`, `file`/`line`, `package`/`fixed_version`,
`confidence`. Nothing downstream needs to know which scanner produced a
finding.

### Custom rules (`engine/rules.py`)
Two independent pieces:
1. **Aggregate scoring** - turns a list of findings into one 0-100 score:
   the worst single finding dominates (so one critical secret already
   scores near the top), plus a damped contribution from every other
   finding (so several medium issues can also add up).
2. **Manifest rules** - a small, explicit blocklist of known
   typosquatted package names plus an edit-distance heuristic against a
   reference list of popular packages, run directly against
   `requirements.txt` (independent of any external scanner - this is the
   project's own hand-written detection logic, the direct counterpart of
   the other project's request-signature rules).

### ML risk model (`engine/ml_model.py`, `engine/train_model.py`)
There is no real historical corpus of "this build was malicious" to train
on, so `train_model.py` generates a labeled synthetic dataset (clean,
minor, dependency-risk, SAST-risk, secret-leak, and multi-issue "builds"),
labels each with an explicit, documented ground-truth rule plus 5% label
noise, extracts the same feature vector used at inference time
(`engine/features.py`), and fits a `RandomForestClassifier`
(scikit-learn). This is deliberately framed as a demonstration model, not
a production claim - see Limitations below.

### Decision engine (`engine/strategy.py`)
Blends the rule score and the ML probability 50/50 into a final 0-100
score, then applies thresholds:
- A critical secret **always** blocks, regardless of score (secrets are
  immediately exploitable; there's no "severity nuance" worth having).
- Score >= 75 -> `BLOCK`.
- 45 <= score < 75 -> `QUARANTINE` (ambiguous; defer to a human).
- Below 45, if there's a dependency finding with a known fixed version and
  nothing else severe -> `AUTO_REMEDIATE`.
- Otherwise, if there were any findings at all -> `ACCEPT_WARN`.
- No findings -> `ACCEPT_CLEAN`.

Every decision carries a human-readable `rationale` list, so the dashboard
can always answer "why was this blocked/allowed?".

### Mitigation strategies, mapped to real CI/CD mechanisms
- **Block** -> the engine step exits non-zero, so GitHub shows a failed
  check on the commit/PR; nothing downstream runs.
- **Quarantine** -> a separate job gated behind a GitHub **Environment**
  with required reviewers. This is a real approval gate, not a simulated
  button - whoever reviews it clicks "Approve" directly in GitHub's own
  UI.
- **Auto-remediate** -> `engine/remediate.py` patches the pinned version
  in `requirements.txt`; the workflow opens an actual pull request with
  that diff via `peter-evans/create-pull-request`.
- **Accept (with/without warning)** -> the build proceeds to `deploy`;
  warnings are recorded in the run report either way.

### Dashboard (`dashboard/`)
A static site (`generate_dashboard.py` + plain HTML/CSS/JS, no server, no
external JS dependency) built by globbing every self-contained JSON file
under `data/runs/` (deliberately no shared index file -- see "Run history
storage" below). It is regenerated and redeployed to GitHub Pages
after every pipeline run, so it's itself continuously delivered rather
than something the team maintains by hand. For `QUARANTINE` runs it links
straight to that run's GitHub Actions page, where the real approval gate
lives - the dashboard surfaces the decision, GitHub owns the actual
control.

## Run history storage

Run reports are committed to a dedicated `pipeline-data` branch (not
`main`) so the application's own history stays clean while still giving
the dashboard a durable, append-only record across runs. Each run writes
its own self-contained JSON file (no shared index) specifically because a
shared index would be clobbered, not merged, by concurrent/sequential CI
jobs that each only ever see their own single new run on checkout.

## Limitations / future work

A full, evidence-based treatment of all of these -- including what this
project adds beyond existing tools, and why each limitation was judged
acceptable or not -- is in **`docs/CASE_STUDY.md`**. Summary:

- The ML model's 11 features (`engine/features.py`) are almost entirely
  linear transforms of the same findings `rule_score()` already consumes
  (and `rule_score` itself is literally one of the 11 features), so the
  "rule + ML ensemble" framing overstates how independent the two halves
  actually are. It is better described as a learned, non-linear
  re-weighting of the rule-based signal than a second, orthogonal model.
- The ML model is trained on **synthetic**, documented labels, not real
  historical pipeline data - there isn't any for a new student project.
  A real deployment would log `(features, human-reviewed outcome)` pairs
  over time and retrain on those.
- Secret detection's hard, unconditional BLOCK sits on top of a tool
  (gitleaks) with a documented ~46% precision in independent benchmarking
  - a real deployment risks noisy, disruptive false-positive blocks
  unless findings are triaged or allowlisted (partially addressed here
  via `.gitleaks.toml`, but that is a path-based mitigation, not a
  precision fix).
- Severity for pip-audit findings is inferred heuristically (pip-audit
  itself doesn't assign one); a production version would enrich via the
  CVE's actual CVSS score.
- The rule thresholds (75 / 45, the 50/50 rule/ML blend) are chosen to be
  explainable for this demo, not tuned against a validation set of real
  incidents.
- Typosquat detection uses a small, illustrative reference package list;
  a real version would check against the full PyPI/npm namespace.
- zizmor's offline audits (`--no-online-audits`) are the only ones run in
  CI; its online checks (e.g. known-vulnerable-actions) need network
  access this project doesn't grant the scanner.
