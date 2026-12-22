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
                v
     +-------------------+
     |   scan (job)      |  gitleaks · Semgrep · pip-audit · Trivy(image) · Trivy(config)
     |  each scanner can |  -> writes raw JSON to security-results/
     |  fail; job doesn't|
     +---------+---------+
               |
               v
     +-------------------+
     |   engine/          |  collectors -> Finding objects
     |  run_engine.py     |  + custom manifest rules (blocklist / typosquat)
     |                    |  -> rules.rule_score()        (deterministic)
     |                    |  -> ml_model.predict_probability()  (learned)
     |                    |  -> strategy.decide()          (final call)
     +---------+---------+
               |
     +---------+-----------------------------+
     |         |              |               |
     v         v              v               v
   BLOCK   QUARANTINE   AUTO_REMEDIATE    ACCEPT_WARN / ACCEPT_CLEAN
  (fail    (GitHub      (apply version    (log + continue)
   job)     Environment  bump, open PR)
            manual
            approval)
               |
               v
     +-------------------+
     |  publish-dashboard |  regenerates a static site from data/runs/*.json
     |  (runs every time) |  and deploys it to GitHub Pages
     +-------------------+
```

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
external JS dependency) built from `data/runs/index.json` and the
per-run detail files. It is regenerated and redeployed to GitHub Pages
after every pipeline run, so it's itself continuously delivered rather
than something the team maintains by hand. For `QUARANTINE` runs it links
straight to that run's GitHub Actions page, where the real approval gate
lives - the dashboard surfaces the decision, GitHub owns the actual
control.

## Run history storage

Run reports are committed to a dedicated `pipeline-data` branch (not
`main`) so the application's own history stays clean while still giving
the dashboard a durable, append-only record across runs.

## Limitations / future work

- The ML model is trained on **synthetic**, documented labels, not real
  historical pipeline data - there isn't any for a new student project.
  A real deployment would log `(features, human-reviewed outcome)` pairs
  over time and retrain on those.
- Severity for pip-audit findings is inferred heuristically (pip-audit
  itself doesn't assign one); a production version would enrich via the
  CVE's actual CVSS score.
- The rule thresholds (75 / 45, the 50/50 rule/ML blend) are chosen to be
  explainable for this demo, not tuned against a validation set of real
  incidents.
- Typosquat detection uses a small, illustrative reference package list;
  a real version would check against the full PyPI/npm namespace.
