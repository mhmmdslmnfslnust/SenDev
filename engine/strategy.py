"""Turns (rule score, ML probability, findings) into one of four mitigation
strategies -- the direct counterpart of the other team's
block/mitigate/accept/defend decision for malicious HTTP requests, applied
here to a CI/CD build instead of a single request.

Strategies
----------
BLOCK            Fail the pipeline outright. Reserved for anything that is
                 immediately exploitable if shipped (a leaked secret) or
                 whose combined risk score is simply too high to let through
                 un-reviewed.
QUARANTINE       Hold the build for a human reviewer (mapped to a GitHub
                 Environment manual-approval gate in the workflow) instead
                 of an automatic yes/no -- for the ambiguous middle ground.
AUTO_REMEDIATE   The findings are dependency CVEs with a known fixed
                 version and nothing else severe is present, so the engine
                 proposes (and the workflow opens) a PR bumping the
                 affected package(s) instead of just blocking the build.
ACCEPT_WARN      Low-severity findings are logged and surfaced on the
                 dashboard, but the build is allowed to proceed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, List

from .ml_model import predict_probability
from .rules import rule_score
from .schema import Finding

BLOCK = "BLOCK"
QUARANTINE = "QUARANTINE"
AUTO_REMEDIATE = "AUTO_REMEDIATE"
ACCEPT_WARN = "ACCEPT_WARN"
ACCEPT_CLEAN = "ACCEPT_CLEAN"

# Final score = weighted blend of the deterministic rule score and the
# model's learned probability, each rescaled to 0-100. Keeping both terms
# (rather than only the ML score) means a single hand-written rule can
# never be silently overridden by the model, and vice versa.
RULE_WEIGHT = 0.5
ML_WEIGHT = 0.5

BLOCK_THRESHOLD = 75.0
QUARANTINE_THRESHOLD = 45.0


@dataclass
class Decision:
    strategy: str
    final_score: float
    rule_score: float
    ml_probability: float
    rationale: List[str] = field(default_factory=list)
    remediation_plan: List[dict] = field(default_factory=list)


def _remediable_dependencies(findings: Iterable[Finding]) -> List[dict]:
    plan = []
    for f in findings:
        if f.category == "dependency" and f.fixed_version and f.package:
            name = f.package.split("==")[0]
            plan.append({"package": name, "fixed_version": f.fixed_version, "rule_id": f.rule_id})
    return plan


def decide(findings: Iterable[Finding]) -> Decision:
    findings = list(findings)

    if not findings:
        return Decision(
            strategy=ACCEPT_CLEAN,
            final_score=0.0,
            rule_score=0.0,
            ml_probability=0.0,
            rationale=["No findings from any scanner; nothing to act on."],
        )

    r_score = rule_score(findings)
    ml_prob = predict_probability(findings)
    final_score = RULE_WEIGHT * r_score + ML_WEIGHT * (ml_prob * 100)

    rationale = [
        f"Rule-based score: {r_score:.1f}/100 (worst finding + weighted tail of the rest).",
        f"ML risk model probability: {ml_prob:.2f} (learned from synthetic labeled run data).",
        f"Blended final score: {final_score:.1f}/100 "
        f"({RULE_WEIGHT:.0%} rules + {ML_WEIGHT:.0%} ML).",
    ]

    has_blocking_secret = any(f.category == "secret" and f.severity == "CRITICAL" for f in findings)
    if has_blocking_secret:
        rationale.append("A CRITICAL secret leak was found -> secrets are always blocking, regardless of score.")
        return Decision(BLOCK, final_score, r_score, ml_prob, rationale)

    if final_score >= BLOCK_THRESHOLD:
        rationale.append(f"Final score >= block threshold ({BLOCK_THRESHOLD}).")
        return Decision(BLOCK, final_score, r_score, ml_prob, rationale)

    if final_score >= QUARANTINE_THRESHOLD:
        rationale.append(
            f"Final score is between quarantine ({QUARANTINE_THRESHOLD}) and block ({BLOCK_THRESHOLD}) "
            "thresholds -> hold for manual review instead of an automatic decision."
        )
        return Decision(QUARANTINE, final_score, r_score, ml_prob, rationale)

    plan = _remediable_dependencies(findings)
    if plan:
        rationale.append(
            f"{len(plan)} dependency finding(s) have a known fixed version and no higher-severity "
            "issue is blocking -> auto-remediate instead of just warning."
        )
        return Decision(AUTO_REMEDIATE, final_score, r_score, ml_prob, rationale, remediation_plan=plan)

    rationale.append("Findings exist but score is low and nothing is auto-fixable -> accept with a logged warning.")
    return Decision(ACCEPT_WARN, final_score, r_score, ml_prob, rationale)
