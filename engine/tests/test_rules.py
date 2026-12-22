from engine.rules import check_manifest, rule_score
from engine.schema import Finding


def test_rule_score_empty():
    assert rule_score([]) == 0.0


def test_rule_score_single_critical_secret():
    f = Finding(tool="gitleaks", category="secret", severity="CRITICAL", rule_id="r1", title="t", confidence=0.95)
    score = rule_score([f])
    assert score > 90  # a single critical secret should dominate the score


def test_rule_score_many_mediums_adds_up():
    meds = [
        Finding(tool="semgrep", category="sast", severity="MEDIUM", rule_id=f"r{i}", title="t", confidence=0.7)
        for i in range(5)
    ]
    assert rule_score(meds) > rule_score(meds[:1])


def test_check_manifest_blocklist_exact_match():
    findings = check_manifest(["reqeusts", "flask"])
    blocked = [f for f in findings if f.rule_id == "blocklist-known-malicious-package"]
    assert len(blocked) == 1
    assert blocked[0].severity == "CRITICAL"


def test_check_manifest_typosquat_heuristic():
    findings = check_manifest(["numpyy"])  # single extra character vs "numpy"
    assert any(f.rule_id == "typosquat-heuristic" for f in findings)


def test_check_manifest_clean_packages_no_findings():
    findings = check_manifest(["flask", "requests", "numpy"])
    assert findings == []
