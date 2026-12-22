"""Turns a list of Findings for one pipeline run into a fixed feature vector.

Shared by training (train_model.py) and inference (ml_model.py) so the two
can never silently drift apart.
"""
from __future__ import annotations

from typing import Iterable, List

from .rules import rule_score
from .schema import Finding

FEATURE_NAMES = [
    "num_findings",
    "num_critical",
    "num_high",
    "num_medium",
    "num_low",
    "num_categories",
    "has_secret",
    "has_unfixed_dependency",
    "max_confidence",
    "avg_confidence",
    "rule_score",
]


def extract_features(findings: Iterable[Finding]) -> List[float]:
    findings = list(findings)
    n = len(findings)

    if n == 0:
        return [0.0] * len(FEATURE_NAMES)

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev_counts[f.severity.upper()] = sev_counts.get(f.severity.upper(), 0) + 1

    categories = {f.category for f in findings}
    has_secret = any(f.category == "secret" for f in findings)
    has_unfixed_dependency = any(
        f.category == "dependency" and not f.fixed_version for f in findings
    )
    confidences = [f.confidence for f in findings]

    return [
        float(n),
        float(sev_counts.get("CRITICAL", 0)),
        float(sev_counts.get("HIGH", 0)),
        float(sev_counts.get("MEDIUM", 0)),
        float(sev_counts.get("LOW", 0)),
        float(len(categories)),
        float(has_secret),
        float(has_unfixed_dependency),
        max(confidences),
        sum(confidences) / n,
        rule_score(findings),
    ]
