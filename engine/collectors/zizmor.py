"""Parse zizmor's JSON (v1) report into Findings.

zizmor (https://docs.zizmor.sh) statically audits GitHub Actions workflow
*configuration itself* -- excessive permissions, unpinned third-party
actions, credential persistence, template injection, and similar
CI/CD-specific misconfigurations. None of the other four scanners look at
the workflow YAML at all; they only look at the application the workflow
builds. This collector is what turns "secure the app that runs in the
pipeline" into "secure the pipeline," which is the gap identified in the
project's case study (see docs/CASE_STUDY.md).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import List

from ..schema import Finding

_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "INFORMATIONAL": "INFO",
}

_CONFIDENCE_MAP = {"HIGH": 0.9, "MEDIUM": 0.7, "LOW": 0.5}


def collect(path: str | Path) -> List[Finding]:
    path = Path(path)
    if not path.exists():
        return []

    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []

    report = json.loads(text)
    findings: List[Finding] = []

    for item in report or []:
        if item.get("ignored"):
            continue

        determinations = item.get("determinations", {})
        severity = _SEVERITY_MAP.get((determinations.get("severity") or "").upper(), "LOW")
        confidence = _CONFIDENCE_MAP.get((determinations.get("confidence") or "").upper(), 0.6)

        file_path = None
        line = None
        locations = item.get("locations") or []
        if locations:
            loc = locations[0]
            try:
                file_path = loc["symbolic"]["key"]["Local"]["verbatim_path"]
            except (KeyError, TypeError):
                file_path = None
            try:
                line = loc["concrete"]["location"]["start_point"]["row"] + 1
            except (KeyError, TypeError):
                line = None

        findings.append(
            Finding(
                tool="zizmor",
                category="workflow",
                severity=severity,
                rule_id=item.get("ident", "unknown-zizmor-rule"),
                title=item.get("desc") or item.get("ident"),
                file=file_path,
                line=line,
                confidence=confidence,
                raw=item,
            )
        )

    return findings
