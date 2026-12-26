"""CLI entrypoint the GitHub Actions workflow calls after the scanners run.

Reads each scanner's raw JSON output, normalizes everything into Findings,
runs the custom manifest rules, computes the rule+ML decision, applies
auto-remediation if that's the chosen strategy, writes the run report for
the dashboard, and exposes the decision to the rest of the workflow via
$GITHUB_OUTPUT so later steps (the quarantine approval gate, the
remediation PR step, the deploy step) can branch on it.

Usage:
    python -m engine.run_engine \
        --results-dir security-results \
        --requirements app/requirements.txt \
        --runs-dir data/runs
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .collectors import (
    collect_gitleaks,
    collect_pip_audit,
    collect_semgrep,
    collect_trivy,
    collect_zizmor,
)
from .remediate import apply_remediation
from .report import build_record, save
from .rules import check_manifest
from .strategy import AUTO_REMEDIATE, BLOCK, decide


def _read_requirement_names(requirements_path: Path) -> list[str]:
    if not requirements_path.exists():
        return []
    names = []
    for line in requirements_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name = line.split("==")[0].split(">=")[0].split("<=")[0].strip()
        names.append(name)
    return names


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results-dir", default="security-results")
    parser.add_argument("--requirements", default="app/requirements.txt")
    parser.add_argument("--runs-dir", default="data/runs")
    args = parser.parse_args()

    results_dir = Path(args.results_dir)
    requirements_path = Path(args.requirements)

    findings = []
    findings += collect_gitleaks(results_dir / "gitleaks.json")
    findings += collect_semgrep(results_dir / "semgrep.json")
    findings += collect_pip_audit(results_dir / "pip-audit.json")
    findings += collect_trivy(results_dir / "trivy-image.json")
    findings += collect_trivy(results_dir / "trivy-config.json")
    findings += collect_zizmor(results_dir / "zizmor.json")
    findings += check_manifest(_read_requirement_names(requirements_path))

    decision = decide(findings)

    if decision.strategy == AUTO_REMEDIATE and decision.remediation_plan:
        changes = apply_remediation(decision.remediation_plan, requirements_path)
        for c in changes:
            print(f"[remediate] {c}")

    record = build_record(findings, decision)
    report_path = save(record, args.runs_dir)

    print("=" * 70)
    print(f"Decision: {decision.strategy}  (final score {decision.final_score:.1f}/100)")
    for line in decision.rationale:
        print(f"  - {line}")
    print(f"Findings: {len(findings)}  |  Report: {report_path}")
    print("=" * 70)

    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as f:
            f.write(f"decision={decision.strategy}\n")
            f.write(f"final_score={decision.final_score:.1f}\n")
            f.write(f"report_path={report_path}\n")

    return 1 if decision.strategy == BLOCK else 0


if __name__ == "__main__":
    sys.exit(main())
