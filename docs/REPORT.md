# Secure CI/CD Pipeline — Project Report

**Course:** Information Security | **Topic area:** Secure CI/CD pipelines
**Team:** Huzaifa Hanif, Muhammad Suleman Faisal

## 1. Problem statement

Modern software is shipped continuously: every commit can reach
production within minutes of being pushed. That speed is also the risk -
a CI/CD pipeline that only checks "does it build and pass tests?" will
happily ship a hardcoded credential, a SQL-injection bug, or a
backdoored dependency just as fast as it ships a good change. This is the
"shift-left" security problem: the later a vulnerability is caught, the
more expensive and more dangerous it is.

We built an automated CI/CD pipeline that treats every build the way a
Web Application Firewall treats every HTTP request: classify it (rules +
a learned model), score its risk, and apply a mitigation strategy -
automatically, on every single push, with no step that depends on someone
remembering to run a scanner by hand.

## 2. Security concepts this project demonstrates

| Concept | Where it shows up |
|---|---|
| **Shift-left security** | All scanning happens pre-merge/pre-deploy, in CI, not after release. |
| **Defense in depth** | Five independent, orthogonal scanners (secrets, SAST, SCA, container/IaC, and the CI/CD workflow configuration itself) - no single tool's blind spot is the whole defense. |
| **Supply-chain security** | pip-audit (known-CVE dependencies) + a custom typosquat/blocklist rule engine over the manifest, mirroring real incidents (e.g. typosquatted PyPI/npm packages used for credential theft). |
| **Secrets management / zero trust** | Any committed secret is treated as already compromised and blocks the build unconditionally - severity nuance doesn't apply once a credential is public. |
| **OWASP Top 10 (A03: Injection)** | The sample app's intentional SQL-injection flaw is a textbook A03 case, caught by static analysis before it ever ships. |
| **Principle of least privilege / human-in-the-loop** | Ambiguous-risk builds don't get an automatic yes/no - they're gated behind a GitHub Environment that requires a human reviewer's explicit approval. |
| **Risk-based decision making** | A single 0-100 score (not a binary pass/fail) drives four distinct responses, matching how real security programs triage findings by severity rather than treating every finding identically. |
| **Explainability / auditability** | Every decision is logged with a plain-language rationale and is visible on a dashboard, not just a pass/fail check - security decisions that can't be explained can't be trusted or improved. |

## 3. System overview

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full diagram and component
breakdown. In short: five scanners, run as parallel CI jobs, feed a custom
policy engine (rule-based scoring + a trained ML risk classifier); the
engine's decision drives one of four mitigation strategies (Block /
Quarantine / Auto-Remediate / Accept); every run is recorded and shown on
an auto-deployed dashboard.

## 4. Relationship to the ML/rule-based WAF reference project

That project classified individual HTTP requests as attack/benign using a
combination of hand-written rules and a trained classifier, then applied
a mitigation (block, mitigate, accept, defend). This project applies the
same *classify -> score -> mitigate* pattern to a different unit of
analysis - a pipeline run instead of a request - and to a different
threat surface - the software supply chain and the build process, instead
of network traffic. The direct mappings are listed in the architecture
doc's comparison table.

## 5. Evaluation

- 18 unit tests cover every collector (including zizmor), the
  rule-scoring logic, the typosquat/blocklist rules, and all five
  decision branches of the strategy engine (`engine/tests/`).
- The ML risk model reaches ~90% accuracy / 0.91 ROC-AUC on a held-out
  split of its (synthetic, documented) training set - see
  `engine/train_model.py` for exactly how that data and those labels are
  generated. **Caveat found during the case study:** several of the
  model's own input features are direct transforms of the same findings
  the rule score already uses, so this is weaker evidence of two
  independent signals agreeing than it looks - see `docs/CASE_STUDY.md`.
- Four end-to-end demo scenarios (`demo/fixtures/`) exercise all five
  decision outcomes without requiring Docker or live scanners, so the
  logic can be verified and re-demonstrated offline.
- Running the project's own workflow file through zizmor found 18 real,
  previously-unknown configuration issues (excessive permissions,
  unpinned third-party actions, missing `persist-credentials: false`, a
  template-injection pattern) *and* a YAML syntax defect that neither
  PyYAML nor zizmor's parser would accept - all fixed; see
  `docs/CASE_STUDY.md` for the before/after.

## 6. Limitations and future work

See `docs/CASE_STUDY.md` for the full, evidence-based treatment (prior
art, sufficiency of coverage, speed, and every limitation found) and the
"Limitations / future work" section of [ARCHITECTURE.md](ARCHITECTURE.md)
for the short version. Most importantly: the ML model is trained on
synthetic, clearly-documented labels rather than real historical incident
data, because none exists yet for a new project, and its features
overlap substantially with the rule score it is blended with. The
natural next step, if this pipeline ran for months on a real codebase,
would be to log reviewer decisions on quarantined builds, add features
that are genuinely independent of the rule score (e.g. commit-level
metadata as in just-in-time defect prediction research), and periodically
retrain the model on that real feedback - closing the loop the same way a
production WAF's classifier is retrained on confirmed attack/benign
traffic over time.
