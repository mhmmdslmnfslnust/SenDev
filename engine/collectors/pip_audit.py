"""Parse pip-audit's JSON report (`pip-audit -f json`) into Findings.

pip-audit itself does not assign a severity level to the vulnerabilities it
finds (it just reports OSV/PyPI advisory IDs). We apply a small, explicit
heuristic here so every dependency finding still has a severity the rest of
the engine can score consistently.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import List

from ..schema import Finding

_HIGH_IMPACT_KEYWORDS = (
    "remote code execution",
    "arbitrary code",
    "deserialization",
    "rce",
)


def _guess_severity(description: str, has_fix: bool) -> str:
    desc = (description or "").lower()
    if any(k in desc for k in _HIGH_IMPACT_KEYWORDS):
        return "CRITICAL"
    return "HIGH" if has_fix else "MEDIUM"


def collect(path: str | Path) -> List[Finding]:
    path = Path(path)
    if not path.exists():
        return []

    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []

    report = json.loads(text)
    # pip-audit has shipped both a bare list and a {"dependencies": [...]}
    # envelope across versions; support both.
    deps = report.get("dependencies", report) if isinstance(report, dict) else report

    findings = []
    for dep in deps:
        name = dep.get("name")
        version = dep.get("version")
        for vuln in dep.get("vulns", []):
            fix_versions = vuln.get("fix_versions") or []
            severity = _guess_severity(vuln.get("description", ""), bool(fix_versions))
            findings.append(
                Finding(
                    tool="pip-audit",
                    category="dependency",
                    severity=severity,
                    rule_id=vuln.get("id", "unknown-vuln"),
                    title=f"{name}=={version}: {vuln.get('id')}",
                    package=f"{name}=={version}",
                    fixed_version=fix_versions[0] if fix_versions else None,
                    confidence=0.85,
                    raw=vuln,
                )
            )
    return findings
