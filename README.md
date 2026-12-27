<p align="center"><img src="assets/logo-wordmark-light.svg" width="360" alt="SenDev"></p>

# SenDev — Secure CI/CD Pipeline

An automated CI/CD pipeline that scans every push/PR for secrets,
insecure code, vulnerable dependencies, container/IaC misconfigurations,
and misconfigurations **in the pipeline's own workflow definition**,
scores the combined risk with a rule-based engine blended with a trained
ML classifier, and automatically applies one of four mitigation
strategies - **Block**, **Quarantine** (human approval gate),
**Auto-Remediate** (opens a PR), or **Accept** (with or without a logged
warning) - then publishes every decision, with its rationale, to a live
dashboard.

It's the CI/CD-pipeline counterpart of a rule+ML Web Application
Firewall: instead of classifying HTTP requests as attack/benign, it
classifies pipeline runs as safe-to-ship or not. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how it all fits
together, and **[docs/CASE_STUDY.md](docs/CASE_STUDY.md)** for the
research behind this version: what already exists, what this project
adds, whether the coverage and speed are actually sufficient, and every
limitation found along the way.

## Layout

```
app/        sample target Flask app (intentionally imperfect: SQLi flaw,
            outdated dependencies, loose Dockerfile - something real for
            the scanners to find)
engine/     the policy engine: collectors, custom rules, ML risk model,
            decision strategy, reporting (this is "our own system")
dashboard/  static dashboard generator, deployed to GitHub Pages
demo/       offline demo scenarios + a script to replay them
docs/       technical docs for the system itself: architecture, case study
assets/     project logo (SVG, dark- and light-background variants)
.github/
  workflows/secure-pipeline.yml   the actual CI/CD pipeline
```

## Running it locally (no Docker / GitHub required)

```bash
python -m venv .venv
.venv/Scripts/activate        # or: source .venv/bin/activate
pip install -r engine/requirements.txt

python -m engine.train_model  # trains engine/models/risk_model.pkl
python -m pytest engine/tests -q

python demo/simulate_run.py --list
python demo/simulate_run.py secret-leak
python demo/simulate_run.py fixable-dependency --dashboard
python -m http.server --directory demo/local-dashboard-data/site 8000
```

## Running it for real (GitHub Actions + Pages)

1. Push this repo to GitHub.
2. In **Settings -> Environments**, create an environment named
   `quarantine-review` and add at least one required reviewer - this is
   what turns the `QUARANTINE` strategy into a real human-approval gate.
3. In **Settings -> Pages**, set the source to "GitHub Actions".
4. Push a commit. The `secure-pipeline` workflow scans it, decides a
   strategy, and (depending on the decision) fails the build, opens a PR,
   waits for approval, or deploys - then redeploys the dashboard.
5. See [demo/README.md](demo/README.md) for a suggested sequence of
   commits that exercises all four strategies live, for a presentation.

## Why these specific tools

| Threat class | Tool | Why |
|---|---|---|
| Hardcoded secrets | [gitleaks](https://github.com/gitleaks/gitleaks) | Fast, no-install, widely used, simple JSON output |
| Insecure code (SAST) | [Semgrep](https://semgrep.dev/) | `--config auto` gives broad OWASP-style coverage without writing rules by hand |
| Vulnerable dependencies (SCA) | [pip-audit](https://github.com/pypa/pip-audit) | Official PyPA tool, queries the OSV/PyPI advisory database |
| Container & IaC misconfig | [Trivy](https://aquasecurity.github.io/trivy/) | One tool covers both the built image and the Dockerfile itself |
| CI/CD workflow misconfig | [zizmor](https://docs.zizmor.sh/) | Audits the workflow YAML itself (excessive permissions, unpinned actions, credential persistence, template injection) - the pipeline's own config, not the app it builds |

Every tool's raw output is treated as *evidence*, not a verdict - the
engine in `engine/` is the only thing that decides what happens next.

## Speed

The five scanners run as five **parallel GitHub Actions jobs**, not
sequential steps in one job (GitHub Actions never parallelizes steps
within a single job - only jobs run concurrently). A dedicated
`aggregate` job downloads every scanner's JSON artifact and runs the
decision engine once everything has finished. See
[docs/CASE_STUDY.md](docs/CASE_STUDY.md) for the reasoning and the Trivy
vulnerability-DB caching added alongside it.
