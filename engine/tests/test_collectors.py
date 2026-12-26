import json

from engine.collectors import (
    collect_gitleaks,
    collect_pip_audit,
    collect_semgrep,
    collect_trivy,
    collect_zizmor,
)


def test_collect_gitleaks(tmp_path):
    path = tmp_path / "gitleaks.json"
    path.write_text(json.dumps([
        {"RuleID": "aws-access-key", "Description": "AWS Access Key", "File": "app/config.py", "StartLine": 12}
    ]))

    findings = collect_gitleaks(path)
    assert len(findings) == 1
    assert findings[0].category == "secret"
    assert findings[0].severity == "CRITICAL"
    assert findings[0].file == "app/config.py"


def test_collect_gitleaks_missing_file(tmp_path):
    assert collect_gitleaks(tmp_path / "missing.json") == []


def test_collect_semgrep(tmp_path):
    path = tmp_path / "semgrep.json"
    path.write_text(json.dumps({
        "results": [
            {
                "check_id": "python.sql-injection",
                "path": "app/legacy_search.py",
                "start": {"line": 20},
                "extra": {
                    "severity": "ERROR",
                    "message": "Possible SQL injection",
                    "metadata": {"confidence": "HIGH"},
                },
            }
        ]
    }))

    findings = collect_semgrep(path)
    assert len(findings) == 1
    assert findings[0].category == "sast"
    assert findings[0].severity == "HIGH"
    assert findings[0].confidence == 0.9


def test_collect_pip_audit(tmp_path):
    path = tmp_path / "pip-audit.json"
    path.write_text(json.dumps({
        "dependencies": [
            {
                "name": "requests",
                "version": "2.6.0",
                "vulns": [
                    {"id": "PYSEC-2014-0001", "fix_versions": ["2.20.0"], "description": "arbitrary code execution"}
                ],
            }
        ]
    }))

    findings = collect_pip_audit(path)
    assert len(findings) == 1
    assert findings[0].severity == "CRITICAL"  # "arbitrary code" keyword
    assert findings[0].fixed_version == "2.20.0"
    assert findings[0].package == "requests==2.6.0"


def test_collect_trivy(tmp_path):
    path = tmp_path / "trivy-image.json"
    path.write_text(json.dumps({
        "Results": [
            {
                "Target": "app:latest",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2023-0001",
                        "PkgName": "libssl",
                        "InstalledVersion": "1.1.1",
                        "FixedVersion": "1.1.2",
                        "Severity": "HIGH",
                        "Title": "OpenSSL issue",
                    }
                ],
                "Misconfigurations": [
                    {"ID": "DS002", "Title": "Container runs as root", "Severity": "MEDIUM"}
                ],
            }
        ]
    }))

    findings = collect_trivy(path)
    categories = {f.category for f in findings}
    assert categories == {"container", "iac"}
    assert len(findings) == 2


def test_collect_zizmor(tmp_path):
    path = tmp_path / "zizmor.json"
    path.write_text(json.dumps([
        {
            "ident": "excessive-permissions",
            "desc": "excessive permissions on the top-level workflow",
            "url": "https://docs.zizmor.sh/audits/#excessive-permissions",
            "determinations": {"confidence": "High", "severity": "High", "persona": "Regular"},
            "locations": [
                {
                    "symbolic": {"key": {"Local": {"verbatim_path": ".github/workflows/secure-pipeline.yml"}}},
                    "concrete": {"location": {"start_point": {"row": 17, "column": 2}}},
                }
            ],
            "ignored": False,
        },
        {
            "ident": "ignored-rule",
            "desc": "should be dropped",
            "determinations": {"confidence": "Low", "severity": "Low"},
            "locations": [],
            "ignored": True,
        },
    ]))

    findings = collect_zizmor(path)
    assert len(findings) == 1  # the ignored finding is dropped
    assert findings[0].category == "workflow"
    assert findings[0].severity == "HIGH"
    assert findings[0].confidence == 0.9
    assert findings[0].file == ".github/workflows/secure-pipeline.yml"
    assert findings[0].line == 18  # zizmor rows are 0-indexed


def test_collect_zizmor_missing_file(tmp_path):
    assert collect_zizmor(tmp_path / "missing.json") == []
