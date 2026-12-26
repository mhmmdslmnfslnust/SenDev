"""Hand-written, rule-based detection logic.

This module is the direct counterpart of the "rule-based" half of the other
team's WAF project (their regex/signature rules for malicious HTTP
requests). Here the rules look at the *supply chain* instead of HTTP
traffic: known-malicious package names and typosquats in the manifest, plus
a severity/category weighting scheme used to turn a pile of scanner findings
into a single 0-100 risk score.
"""
from __future__ import annotations

from typing import Iterable, List

from .schema import Finding

# --- Aggregate risk scoring over collected findings --------------------

SEVERITY_WEIGHT = {"CRITICAL": 100, "HIGH": 70, "MEDIUM": 40, "LOW": 15, "INFO": 5}

# A finding category can make the same severity "count for more" -- a
# critical *secret* leak is categorically worse than a critical looking
# dependency advisory that merely has no patch yet.
CATEGORY_MULTIPLIER = {
    "secret": 1.15,
    "sast": 1.0,
    "dependency": 0.9,
    "container": 0.85,
    "iac": 0.8,
    # Pipeline-configuration hygiene (zizmor): real supply-chain hardening,
    # but one step removed from an immediately exploitable runtime flaw in
    # the scanned app itself, so it weighs the least of all categories.
    "workflow": 0.7,
}


def finding_score(finding: Finding) -> float:
    base = SEVERITY_WEIGHT.get(finding.severity.upper(), 10)
    base *= CATEGORY_MULTIPLIER.get(finding.category, 1.0)
    base *= finding.confidence
    return base


def rule_score(findings: Iterable[Finding]) -> float:
    """Combine all findings into one 0-100 risk score.

    Take the single worst finding as the dominant signal (one critical
    secret should already push the score near the top), then add a smaller
    amount for every additional finding so that *many* medium-severity
    issues can also escalate a build, not just one severe one.
    """
    findings = list(findings)
    if not findings:
        return 0.0

    scored = sorted((finding_score(f) for f in findings), reverse=True)
    worst = scored[0]
    extra = sum(scored[1:]) * 0.08  # diminishing-returns tail contribution
    return min(100.0, worst + extra)


# --- Supply-chain manifest rules ----------------------------------------

# A short, illustrative blocklist of real-world typosquatting incidents
# reported against PyPI/npm, used to demonstrate exact-match blocking.
KNOWN_MALICIOUS_PACKAGES = {
    "python3-dateutil",  # typosquat of python-dateutil
    "urllib",  # typosquat of urllib3 / stdlib confusion
    "reqeusts",  # typosquat of requests
    "djangoo",  # typosquat of django
    "flaskk",  # typosquat of flask
}

# A tiny slice of popular packages used as the reference set for the
# edit-distance typosquat heuristic below.
POPULAR_PACKAGES = {
    "flask",
    "django",
    "requests",
    "numpy",
    "pandas",
    "pyyaml",
    "jinja2",
    "urllib3",
    "boto3",
    "cryptography",
}


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        prev = cur
    return prev[-1]


def check_manifest(package_names: Iterable[str]) -> List[Finding]:
    """Run the custom supply-chain rules against a list of dependency names."""
    findings: List[Finding] = []

    for raw_name in package_names:
        name = raw_name.strip().lower()
        if not name:
            continue

        if name in KNOWN_MALICIOUS_PACKAGES:
            findings.append(
                Finding(
                    tool="custom-rules",
                    category="dependency",
                    severity="CRITICAL",
                    rule_id="blocklist-known-malicious-package",
                    title=f"'{raw_name}' is a known malicious/typosquat package",
                    package=raw_name,
                    confidence=0.98,
                )
            )
            continue

        for popular in POPULAR_PACKAGES:
            if name == popular:
                break
            distance = _levenshtein(name, popular)
            if 0 < distance <= 2 and len(name) >= 4:
                findings.append(
                    Finding(
                        tool="custom-rules",
                        category="dependency",
                        severity="HIGH",
                        rule_id="typosquat-heuristic",
                        title=(
                            f"'{raw_name}' closely resembles popular package "
                            f"'{popular}' (edit distance {distance}) - possible typosquat"
                        ),
                        package=raw_name,
                        confidence=0.6,
                    )
                )
                break

    return findings
