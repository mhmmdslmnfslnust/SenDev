"""Shared data model for every finding the pipeline produces.

Every scanner (gitleaks, Semgrep, pip-audit, Trivy, ...) speaks its own JSON
dialect. Collectors translate each one into this single `Finding` shape so
the rest of the engine (rules, ML scoring, strategy selection, reporting,
dashboard) never has to know which tool produced what.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Optional

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

CATEGORIES = ("secret", "sast", "dependency", "container", "iac", "workflow")


@dataclass
class Finding:
    tool: str  # "gitleaks" | "semgrep" | "pip-audit" | "trivy" | "zizmor" | "custom-rules"
    category: str  # one of CATEGORIES
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    rule_id: str
    title: str
    file: Optional[str] = None
    line: Optional[int] = None
    package: Optional[str] = None
    fixed_version: Optional[str] = None
    confidence: float = 0.8  # 0..1, tool-reported or a sane default
    raw: dict = field(default_factory=dict)

    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get((self.severity or "").upper(), 0)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("raw", None)  # keep reports small; raw stays available in-process only
        return d
