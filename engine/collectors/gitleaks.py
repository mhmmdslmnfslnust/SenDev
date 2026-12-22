"""Parse gitleaks' JSON report (`gitleaks detect -f json`) into Findings."""
from __future__ import annotations

import json
from pathlib import Path
from typing import List

from ..schema import Finding

# gitleaks doesn't assign severities itself; every leaked secret is treated
# as high-impact by default because a committed credential is immediately
# usable by an attacker regardless of "how bad" the rule sounds.
_DEFAULT_SEVERITY = "CRITICAL"


def collect(path: str | Path) -> List[Finding]:
    path = Path(path)
    if not path.exists():
        return []

    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []

    leaks = json.loads(text)
    if leaks is None:
        return []

    findings = []
    for leak in leaks:
        findings.append(
            Finding(
                tool="gitleaks",
                category="secret",
                severity=_DEFAULT_SEVERITY,
                rule_id=leak.get("RuleID", "unknown-secret-rule"),
                title=f"Possible secret: {leak.get('Description', 'unnamed rule')}",
                file=leak.get("File"),
                line=leak.get("StartLine"),
                confidence=0.95,
                raw=leak,
            )
        )
    return findings
