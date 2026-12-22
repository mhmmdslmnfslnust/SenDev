"""Parse Trivy's JSON report (image *and* config/IaC scans) into Findings."""
from __future__ import annotations

import json
from pathlib import Path
from typing import List

from ..schema import Finding


def collect(path: str | Path) -> List[Finding]:
    path = Path(path)
    if not path.exists():
        return []

    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []

    report = json.loads(text)
    findings: List[Finding] = []

    for result in report.get("Results", []) or []:
        target = result.get("Target")

        for v in result.get("Vulnerabilities", []) or []:
            findings.append(
                Finding(
                    tool="trivy",
                    category="container",
                    severity=(v.get("Severity") or "MEDIUM").upper(),
                    rule_id=v.get("VulnerabilityID", "unknown-cve"),
                    title=v.get("Title") or v.get("VulnerabilityID"),
                    file=target,
                    package=f"{v.get('PkgName')}=={v.get('InstalledVersion')}",
                    fixed_version=v.get("FixedVersion"),
                    confidence=0.85,
                    raw=v,
                )
            )

        for m in result.get("Misconfigurations", []) or []:
            findings.append(
                Finding(
                    tool="trivy",
                    category="iac",
                    severity=(m.get("Severity") or "MEDIUM").upper(),
                    rule_id=m.get("ID", "unknown-misconfig"),
                    title=m.get("Title") or m.get("Message"),
                    file=target,
                    confidence=0.75,
                    raw=m,
                )
            )

    return findings
