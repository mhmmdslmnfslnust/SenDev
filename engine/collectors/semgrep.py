"""Parse Semgrep's JSON report (`semgrep --json`) into Findings."""
from __future__ import annotations

import json
from pathlib import Path
from typing import List

from ..schema import Finding

_SEVERITY_MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
_CONFIDENCE_MAP = {"HIGH": 0.9, "MEDIUM": 0.7, "LOW": 0.5}


def collect(path: str | Path) -> List[Finding]:
    path = Path(path)
    if not path.exists():
        return []

    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []

    report = json.loads(text)
    results = report.get("results", [])

    findings = []
    for r in results:
        extra = r.get("extra", {})
        metadata = extra.get("metadata", {})
        sev = _SEVERITY_MAP.get((extra.get("severity") or "").upper(), "MEDIUM")
        conf = _CONFIDENCE_MAP.get((metadata.get("confidence") or "").upper(), 0.7)

        findings.append(
            Finding(
                tool="semgrep",
                category="sast",
                severity=sev,
                rule_id=r.get("check_id", "unknown-rule"),
                title=extra.get("message", "Semgrep finding"),
                file=r.get("path"),
                line=(r.get("start") or {}).get("line"),
                confidence=conf,
                raw=r,
            )
        )
    return findings
