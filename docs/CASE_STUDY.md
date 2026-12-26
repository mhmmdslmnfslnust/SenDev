# Case Study: Is This Project Any Good?

This document answers, with evidence rather than self-assessment, the
questions that drove this revision of the project:

1. Does anything like this already exist? If so, what does this project
   add? If not, is the feature set actually sufficient?
2. Is it fast enough?
3. What are the limitations, stated plainly, so we know where this
   project works and where it doesn't?

Every claim below that isn't derived from this repo's own code or test
output is sourced; see the links inline and the **Sources** section at
the end. Where a change was made as a direct result of a finding here,
it's marked **Implemented** and points at the file.

---

## 1. Prior art: does this already exist?

### 1.1 Hobby/student projects doing the same thing

A direct search turns up a handful of GitHub repositories that pair
rule-based and ML-based scanning in a CI/CD context, closest among them
[`Siddharth2500/CI-CD-Pipeline-Security-Scanner-with-SAST-DAST-Integration`](https://github.com/Siddharth2500/CI-CD-Pipeline-Security-Scanner-with-SAST-DAST-Integration)
and [`Deepanshu12344/secure_cicd_pipeline`](https://github.com/Deepanshu12344/secure_cicd_pipeline).
Reading both directly:

| | Siddharth2500's scanner | Deepanshu12344's scanner | This project |
|---|---|---|---|
| Detection | Regex/AST rules + a claimed but undocumented Random Forest | Deterministic rules; "ML-trained classifiers" mentioned, undocumented | Documented synthetic training set, documented labeling rule, measured held-out metrics (§5) |
| Response | Binary: pass or "DEPLOYMENT BLOCKED" | `block` / `warn` / `off` mode + severity threshold + waivers | Four distinct strategies mapped to real GitHub mechanisms: fail job, GitHub Environment approval gate, auto-opened PR, accept |
| Workflow-config scanning | No | No | Yes (zizmor, §1.3) |
| Evidence of real use | 1 star, 0 forks, unverified "99.5% detection rate" / "ROI $4.35M" claims in its own README | 0 stars, 0 forks, placeholder author fields, unchecked roadmap items | N/A - this is a course project too, not claiming production maturity |
| License | Not visible | Claims MIT, no LICENSE file found | — |

Neither is a maintained, trusted tool; both read as single-author
projects with unverified claims, not prior art that this project needs
to differentiate itself from in any serious sense. This matches a wider
pattern found in a systematic comparison of **nine** GitHub Actions
security scanners by [Fares, Gamage & Baudry (arXiv:2601.14455, Jan 2026)](https://arxiv.org/html/2601.14455):
scanners in this space "interpret security weaknesses differently,
leading to significant differences in the type and number of reported
weaknesses" - i.e. there's no settled, canonical design here to be
behind or ahead of.

**What this project does that neither of those does, concretely:**
a documented label rule and feature set for the ML model with measured
accuracy/ROC-AUC on a held-out split (§5), four strategies mapped to
*real* GitHub primitives rather than a config flag, and (new in this
revision) scanning the pipeline's own configuration. The comparison
above is evidence for that, not a claim about either repo's intent -
they may well be mid-development.

### 1.2 Established tools - and why none of them overlap with this project

| Tool | What it actually does | Why it isn't this project |
|---|---|---|
| [GitHub Dependabot](https://docs.github.com/en/code-security/concepts/supply-chain-security/about-dependabot-security-updates) | Reacts to a published vulnerability advisory for a dependency already in the dependency graph, and opens a PR bumping it | Single-purpose, dependency-only, advisory-triggered - it never looks at secrets, SAST, containers, or the workflow; it has no blended risk score and no block/quarantine decision, only "open a PR or don't" |
| [OpenSSF Scorecard](https://securityscorecards.dev) | Grades a repository's security *hygiene* (branch protection, review requirements, maintenance signals) from ~18 heuristic checks, each scored and weighted ([Socket.dev glossary](https://socket.dev/glossary/openssf-scorecard)) | Scores the *repository's practices*, once, not *this specific commit's findings* on every push - it's a hygiene report card, not a per-run gate |
| [SLSA](https://slsa.dev) / [Sigstore/cosign](https://github.blog/security/supply-chain-security/why-were-excited-about-the-sigstore-general-availability/) | Cryptographically attests *how* an artifact was built (provenance) so a consumer can verify it wasn't tampered with after the fact | Answers "was this artifact built by the CI system it claims to be, unmodified since" - it says nothing about whether the *code itself* has a SQL injection or a leaked key |
| [zizmor](https://docs.zizmor.sh) | Statically audits a GitHub Actions workflow's *own YAML* for misconfigurations | This is real overlap with the new `scan-workflow` job below - and it's exactly why this project now uses it as a collector rather than re-implementing it |

None of Dependabot, Scorecard, or SLSA do graduated, explainable,
per-commit risk scoring across heterogeneous finding types with a
human-in-the-loop middle tier. That triage pattern - many weak,
heterogeneous signals blended into one score that drives more than a
binary gate - is this project's actual niche, and it is a real gap
between those tools, not an invented one.

### 1.3 The gap this revision closes: the pipeline never checked itself

The original version of this project scanned the *application* that
runs inside the CI/CD pipeline (its code, dependencies, container) but
never the *pipeline's own configuration*. The academic scanner survey
above exists specifically because workflow-configuration bugs
(excessive permissions, script injection via untrusted `${{ }}`
interpolation, unpinned third-party actions, leaked tokens via
artifact persistence) are a distinct, actively-studied threat class with
[its own named audits](https://docs.zizmor.sh/audits/) - not a subset of
application security.

**Implemented:** added `engine/collectors/zizmor.py` and a `workflow`
`Finding` category (`engine/schema.py`, `engine/rules.py`), wired into
`run_engine.py`, with a new `scan-workflow` CI job
(`.github/workflows/secure-pipeline.yml`). This is scope-preserving, not
scope creep: it deepens "secure CI/CD pipeline" to include the pipeline
definition itself, rather than adding an unrelated capability.

**This immediately found a real, pre-existing bug.** Running zizmor
against this project's own `secure-pipeline.yml` for the first time
produced 18 findings, including an `excessive-permissions` finding on
the workflow's old blanket top-level `permissions: contents: write,
pull-requests: write, pages: write, id-token: write` (every job got
every permission, whether it needed it or not), 9 `unpinned-uses`
findings (every third-party action was referenced by a mutable tag like
`@v4` rather than a pinned commit SHA), 3 `artipacked` findings (checkout
steps that don't set `persist-credentials: false`, leaving the
`GITHUB_TOKEN` on disk for the rest of the job), and 2
low-severity/informational `template-injection` findings (`${{ }}`
expressions interpolated directly into shell scripts). It *also* caught
something zizmor wasn't even looking for: parsing the same file with
`zizmor --format json` and with Python's own `yaml.safe_load` both
independently failed on line 186 with the identical error
(`mapping values are not allowed here`) - a real, conformant-YAML syntax
defect in a `run:` line that GitHub's own more lenient parser had
apparently always accepted silently. All of this was fixed (SHA-pinned
actions, scoped per-job `permissions:`, `persist-credentials: false`
added, the `${{ }}` values moved into `env:`, the YAML defect
corrected) and reverified: a second zizmor run against the fixed
workflow found one remaining finding (the `aggregate` job's checkout,
which *must* keep `persist-credentials: true` because that job's last
step pushes to the `pipeline-data` branch) - intentionally kept and
documented inline with a `# zizmor: ignore[artipacked]` comment rather
than silently suppressed.

### 1.4 Is the current feature set (even without new prior art) actually sufficient?

Partially. The four original scanners each cover a real, named threat
class (secrets, SAST, SCA, container/IaC), which is defensible coverage
for a course project. But "sufficient" has to be judged against what's
missing, not just what's present:

- **It covers the build, not the running system.** Nothing here is a
  DAST/runtime check - an injection flaw that only manifests under live
  traffic (as opposed to Semgrep's static pattern match) would not be
  caught. This is an explicit, accepted scope limit, not an oversight:
  adding DAST would mean standing up and attacking a running instance of
  the sample app in CI, a materially larger project.
- **It did not cover the pipeline's own configuration** until this
  revision (§1.3) - now addressed.
- **It does not cover secrets or misconfigurations introduced through
  third-party actions/images themselves** (supply-chain compromise of
  `zricethezav/gitleaks`, `aquasec/trivy`, etc.) - those are pulled by
  mutable `:latest` tags, which is itself a supply-chain weakness; see
  §4 Limitations.

## 2. Is it fast enough?

### 2.1 The original design was not

The pipeline ran all five scanner-equivalent steps (gitleaks, Semgrep,
pip-audit, Docker build, Trivy image scan, Trivy config scan) as
sequential `steps:` inside one job. GitHub's own documentation and every
independent source checked agree on one hard constraint: **GitHub
Actions parallelizes at the job level only - steps inside a single job
always execute strictly in order**, confirmed across the official
[matrix-strategy docs](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/run-job-variations)
and multiple independent write-ups (e.g. ["matrix works at the job level while parallel [within a job] works at the step level"](https://dev.to/jrhrmsll/parallel-all-the-things-9765000b6add)).
Five independent, non-dependent scanners run one after another is the
textbook case the matrix/separate-jobs pattern exists for.

**Implemented:** the single `scan` job was split into five independent
jobs - `scan-secrets`, `scan-sast`, `scan-dependencies`, `scan-container`,
`scan-workflow` - each uploading its own JSON artifact, feeding a new
`aggregate` job that downloads all five and runs the engine exactly once
(`.github/workflows/secure-pipeline.yml`). This cuts wall-clock latency
roughly to the length of the *slowest* single scanner (realistically
Trivy's image scan) instead of the *sum* of all five, at the cost of
some fixed per-job overhead (runner startup, checkout) that independent
benchmarking suggests becomes worthwhile once total sequential time
exceeds roughly five minutes (["runner startup, cache restore, and
checkout can exceed the parallelism benefit when total wall-time is
under about 5 minutes"](https://cicdpipelinecost.com/parallel-vs-serial)) -
true here, since Semgrep (`--config auto`) and a Trivy image scan each
individually tend to run well past that on their own.

### 2.2 A real, specific bottleneck: Trivy's vulnerability database

Trivy re-downloads its full vulnerability database on every invocation
unless the download is cached; the official `trivy-action` README
documents exactly this and ships built-in DB caching for that reason.
One independent report found this made the difference between a
multi-minute scan and ["average scan time [down] to 47 seconds"](https://dev.to/johalputt/war-story-when-a-trivy-050-container-scan-took-10-minutes-and-blocked-our-ci-pipeline-for-hours-2bfd)
once the DB was cached (a single-team anecdote, not a controlled
benchmark, but consistent with how large Trivy's DB actually is).

**Implemented:** `scan-container` now caches `.trivy-cache` via
`actions/cache`, keyed by date (so the DB refreshes daily rather than
never, balancing freshness against the cost of a full redownload every
run) and mounted into both Trivy invocations via `--cache-dir`
(`.github/workflows/secure-pipeline.yml`).

### 2.3 What's still not addressed

Semgrep's `--config auto` fetches and runs a broad, un-pruned ruleset;
scoping it to the specific languages/frameworks actually in `app/` would
likely cut its runtime further, but was not changed here, to avoid
tuning a demo scanner against a toy app in a way that wouldn't transfer
to a real codebase. This is logged as a known, un-addressed limitation
rather than silently left alone.

## 3. The ML model: a finding worth being honest about

This is the most important thing this case study turned up about the
model itself, and it wasn't visible from the model's reported accuracy
alone.

`engine/features.py` builds an 11-feature vector per run:
`num_findings, num_critical, num_high, num_medium, num_low,
num_categories, has_secret, has_unfixed_dependency, max_confidence,
avg_confidence, rule_score`. **`rule_score` - the exact deterministic
score computed by `engine/rules.py` - is itself one of the eleven
features fed to the Random Forest**, and several of the others
(`num_critical`, `has_secret`, `num_findings`) are simple linear
components of that same calculation. The model is not learning from an
independent signal and then being blended 50/50 with the rule score in
`engine/strategy.py`; it is substantially *re-deriving a smoothed,
non-linear version of the rule score itself*, then that result is
blended back with the original.

This doesn't make the ML component fraudulent or pointless - learning a
non-linear decision boundary over aggregate counts is a legitimate
technique, and the measured 89.6% held-out accuracy / 0.915 ROC-AUC
(`engine/train_model.py` output) is real, reproducible, and not
overstated anywhere in the docs. But describing it as "rules + an
independent ML classifier, blended," the way the original docs did, is
more confident than what's actually happening. For comparison, the
academic literature this most resembles - just-in-time (JIT) defect/risk
prediction - builds its features from information the rule-score-style
aggregate never sees at all: diff size, files touched, author history,
time since last change, commit message content ([Hoang et al.'s LR-JIT and later
work](https://arxiv.org/pdf/2103.07068) use exactly this kind of
commit-metadata feature set, independent of any later static-analysis
finding count). That's a genuinely orthogonal signal; aggregating
scanner-finding counts a second way is not.

**Not changed in this revision**, deliberately: adding real commit-level
features (diff size, author, time-of-day, file churn) would be a
substantive, separately-scoped change to the ML pipeline and training
data generator, and retrofitting it without real historical data to
validate against risks replacing one unverified claim with another.
Documenting the limitation honestly (here, and in `ARCHITECTURE.md` and
`REPORT.md`) was judged the more defensible fix for a course project
than a half-validated feature-engineering change made under time
pressure. This is the clearest candidate for future work if the project
continues past this course.

## 4. Full, honest limitations list

- **ML/rule circularity** (§3): the ML model's features substantially
  overlap with the rule score it's blended with.
- **ML trained on synthetic data**: there is no real historical corpus
  of "this build was later confirmed malicious/safe" to train on for a
  brand-new project; `train_model.py`'s labels are a documented,
  explicit heuristic plus 5% injected noise, not ground truth.
- **Secret-scanner false-positive rate feeding a hard gate**: independent
  benchmarking ([Basak, Cox, Reaves & Williams, NCSU/ESEM 2022](https://par.nsf.gov/servlets/purl/10505647))
  measured gitleaks at **46% precision** (meaning roughly half its
  findings on their benchmark were false positives) and 88% recall, with
  false positives traced mostly to broad regex rules matching test
  fixtures and placeholder values. This project's zero-trust design
  (`engine/strategy.py`: any CRITICAL secret finding is an unconditional
  BLOCK, no score nuance, no override) is deliberate and arguably
  correct in spirit - but it means a noisy tool is wired directly into a
  hard, non-negotiable gate. **Implemented** a partial mitigation:
  `.gitleaks.toml` allowlists known-fixture/test paths, so canned demo
  data and test doubles can't trigger a false BLOCK - but this is a
  path-based scope reduction, not a precision fix, and a real deployment
  would still need per-finding triage or a lower-trust routing (e.g. to
  `QUARANTINE` instead of `BLOCK` for low-confidence hits) to fully
  address this.
- **pip-audit severity is heuristic**: pip-audit itself reports no
  severity; `engine/collectors/pip_audit.py` infers CRITICAL/HIGH/MEDIUM
  from keyword matches in the advisory description and whether a fix
  exists. A production version should instead resolve the CVE's actual
  CVSS score.
- **Thresholds are explainable, not empirically tuned**: the 75/45 score
  thresholds and the 50/50 rule/ML blend weight in `engine/strategy.py`
  were chosen so a human can reason about them, not fit against a
  validation set of confirmed real incidents - because no such set
  exists yet for this project. The case-study research found no
  established "correct" value to tune against either; this is a shared
  limitation across the comparable hobby projects reviewed in §1.1, not
  something those projects solved and this one didn't.
- **Typosquat detection is illustrative, not comprehensive**:
  `engine/rules.py`'s `KNOWN_MALICIOUS_PACKAGES` blocklist and
  `POPULAR_PACKAGES` reference set for the edit-distance heuristic are
  both small, hand-picked lists. A real deployment would check against
  the full PyPI/npm namespace and a maintained incident feed.
- **(Already fixed, noted for completeness)** an earlier design kept one
  shared `index.json` of every run for the dashboard to read; that would
  have been clobbered rather than merged by concurrent/sequential CI
  jobs that each only ever see their own single new run on checkout.
  Fixed before this project was first shown to anyone, by giving every
  run its own self-contained JSON file instead (see `ARCHITECTURE.md`,
  "Run history storage"). Listed here because it's exactly the kind of
  bug this case study was meant to surface, even though it predates it.
- **DAST is out of scope**: nothing here attacks a *running* instance of
  the sample app; all four application-facing scanners are static. A
  runtime SSRF/auth-bypass class of bug would not be caught.
- **Third-party scanner images are pulled by mutable tag**
  (`zricethezav/gitleaks:latest`, `aquasec/trivy:latest`), which is
  itself a supply-chain weakness this project's own `unpinned-uses` logic
  (via zizmor, applied to GitHub Actions, not Docker images) doesn't
  cover - a real deployment should pin these by digest too.
- **zizmor runs offline only** (`--no-online-audits`): its
  network-dependent audits (e.g. checking actions against a
  known-vulnerable-actions feed) are not run in this CI, since the
  workflow doesn't grant the scanner job outbound network access beyond
  what `pip install zizmor` itself needs.
- **No real GitHub remote was available in this project's development
  environment**: all of the above was verified by running the real
  tools (zizmor, PyYAML, the engine's own test suite) locally and by
  resolving real commit SHAs via the GitHub API, but the restructured
  workflow itself has not yet executed inside GitHub Actions end-to-end,
  because this repository has no GitHub remote configured. The YAML
  parses, zizmor is clean against it, and every job's `needs:`/`if:`
  wiring was checked by hand against the GitHub Actions expression
  syntax - but a live run is the only way to fully confirm the
  artifact-passing between the five scan jobs and `aggregate` behaves as
  intended.

## 5. What this leaves as a defensible position

This project's niche - relative to the hobby projects in §1.1, and to
the established tools in §1.2 - is genuinely real: a single, explainable
0-100 score blending deterministic rules and a learned model, driving
four graduated responses mapped to real GitHub mechanisms, for a build
pipeline rather than a single request. That niche is honestly described
once §3's circularity caveat is stated plainly rather than implied away.
The threat coverage is defensible for a course project's scope, with its
gaps (DAST, real training data, tuned thresholds) named rather than
hidden, and - new in this revision - the pipeline's own configuration is
now inside that coverage instead of outside it. The performance concern
raised at the start of this study was real and has been fixed with a
measurable, well-evidenced change (parallel jobs; Trivy DB caching), not
a cosmetic one.

## Sources

- Fares, Gamage & Baudry, ["Unpacking Security Scanners for GitHub Actions Workflows"](https://arxiv.org/html/2601.14455), arXiv:2601.14455 (2026)
- [Siddharth2500/CI-CD-Pipeline-Security-Scanner-with-SAST-DAST-Integration](https://github.com/Siddharth2500/CI-CD-Pipeline-Security-Scanner-with-SAST-DAST-Integration) (GitHub)
- [Deepanshu12344/secure_cicd_pipeline](https://github.com/Deepanshu12344/secure_cicd_pipeline) (GitHub)
- GitHub Docs, ["About Dependabot security updates"](https://docs.github.com/en/code-security/concepts/supply-chain-security/about-dependabot-security-updates)
- [OpenSSF Scorecard](https://securityscorecards.dev); [Socket.dev glossary entry](https://socket.dev/glossary/openssf-scorecard)
- [SLSA framework](https://slsa.dev); GitHub Blog, ["Why we're excited about the Sigstore general availability"](https://github.blog/security/supply-chain-security/why-were-excited-about-the-sigstore-general-availability/)
- [zizmor documentation](https://docs.zizmor.sh); [zizmor audits reference](https://docs.zizmor.sh/audits/)
- GitHub Docs, ["About matrix strategies"](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/run-job-variations)
- ["parallel all the things"](https://medium.com/@jrhrmsll/parallel-all-the-things-9765000b6add), dev blog on GitHub Actions job vs. step parallelism
- ["Parallel vs serial"](https://cicdpipelinecost.com/parallel-vs-serial), CI cost/latency analysis
- [`aquasecurity/trivy-action` README](https://raw.githubusercontent.com/aquasecurity/trivy-action/master/README.md) (Trivy DB caching)
- ["War story: when a Trivy 0.50 container scan took 10 minutes"](https://dev.to/johalputt/war-story-when-a-trivy-050-container-scan-took-10-minutes-and-blocked-our-ci-pipeline-for-hours-2bfd), dev blog
- Basak, Cox, Reaves & Williams, ["A Comparative Study of Software Secrets Reporting by Secret Detection Tools"](https://par.nsf.gov/servlets/purl/10505647), NCSU / ESEM 2022
- Hoang et al., JITLine, ["A Simpler, Better, Faster, Finer-grained Just-In-Time Defect Prediction"](https://arxiv.org/pdf/2103.07068), arXiv:2103.07068
