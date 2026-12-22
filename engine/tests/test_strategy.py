from engine.schema import Finding
from engine.strategy import ACCEPT_CLEAN, ACCEPT_WARN, AUTO_REMEDIATE, BLOCK, decide


def test_decide_no_findings_is_accept_clean():
    decision = decide([])
    assert decision.strategy == ACCEPT_CLEAN


def test_decide_critical_secret_always_blocks():
    f = Finding(tool="gitleaks", category="secret", severity="CRITICAL", rule_id="r", title="t", confidence=0.95)
    decision = decide([f])
    assert decision.strategy == BLOCK


def test_decide_low_severity_single_finding_accepts_with_warning():
    f = Finding(tool="semgrep", category="sast", severity="LOW", rule_id="r", title="t", confidence=0.5)
    decision = decide([f])
    assert decision.strategy == ACCEPT_WARN


def test_decide_fixable_dependency_only_auto_remediates():
    f = Finding(
        tool="pip-audit",
        category="dependency",
        severity="MEDIUM",
        rule_id="r",
        title="t",
        package="requests==2.6.0",
        fixed_version="2.31.0",
        confidence=0.6,
    )
    decision = decide([f])
    assert decision.strategy == AUTO_REMEDIATE
    assert decision.remediation_plan[0]["package"] == "requests"
    assert decision.remediation_plan[0]["fixed_version"] == "2.31.0"


def test_decide_many_high_severity_findings_blocks_or_quarantines():
    findings = [
        Finding(tool="trivy", category="container", severity="HIGH", rule_id=f"r{i}", title="t", confidence=0.85)
        for i in range(5)
    ]
    decision = decide(findings)
    assert decision.strategy in ("BLOCK", "QUARANTINE")
