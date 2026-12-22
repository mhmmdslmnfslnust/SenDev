"""Builds and persists the per-run report the dashboard reads.

Each run is written as one self-contained JSON file; there is no separate
index to keep in sync. The dashboard (dashboard/generate_dashboard.py)
simply globs every report file in the runs directory - this makes run
history trivially mergeable across CI jobs (append-only files on a
dedicated branch) with no risk of one job's index overwriting another's.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .schema import Finding
from .strategy import Decision


def _run_metadata() -> dict:
    """Pull whatever GitHub Actions context is available; sane local defaults otherwise."""
    sha = os.environ.get("GITHUB_SHA", "local")
    repo = os.environ.get("GITHUB_REPOSITORY", "local/repo")
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    run_id = os.environ.get("GITHUB_RUN_ID")
    return {
        "commit": sha,
        "short_commit": sha[:7],
        "branch": os.environ.get("GITHUB_REF_NAME", "local"),
        "repository": repo,
        "actor": os.environ.get("GITHUB_ACTOR", os.environ.get("USERNAME", "local-user")),
        "run_id": run_id,
        "run_url": f"{server}/{repo}/actions/runs/{run_id}" if run_id else None,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def build_record(findings: Iterable[Finding], decision: Decision) -> dict:
    findings = list(findings)
    return {
        **_run_metadata(),
        "decision": decision.strategy,
        "final_score": round(decision.final_score, 1),
        "rule_score": round(decision.rule_score, 1),
        "ml_probability": round(decision.ml_probability, 3),
        "rationale": decision.rationale,
        "remediation_plan": decision.remediation_plan,
        "findings": [f.to_dict() for f in findings],
        "finding_counts": {
            "total": len(findings),
            "by_severity": {
                sev: sum(1 for f in findings if f.severity.upper() == sev)
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
            },
            "by_category": {
                cat: sum(1 for f in findings if f.category == cat)
                for cat in sorted({f.category for f in findings})
            },
        },
    }


def save(record: dict, runs_dir: str | Path = "data/runs") -> Path:
    runs_dir = Path(runs_dir)
    runs_dir.mkdir(parents=True, exist_ok=True)

    run_file = runs_dir / f"{record['short_commit']}-{record['run_id'] or 'local'}.json"
    run_file.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return run_file
