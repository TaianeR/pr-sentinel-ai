from app.services.sarif_exporter import build_sarif


def test_build_sarif_includes_all_registered_rules():
    report = build_sarif([])

    assert report["version"] == "2.1.0"
    assert report["$schema"].endswith("sarif-schema-2.1.0.json")

    rules = report["runs"][0]["tool"]["driver"]["rules"]

    assert {rule["id"] for rule in rules} == {
        "PY001",
        "PY002",
        "PY003",
        "PY004",
        "PY005",
        "PY006",
        "PY007",
    }


def test_build_sarif_maps_findings_and_severities():
    findings = [
        {
            "rule_id": "PY002",
            "title": "Dynamic code execution with eval()",
            "severity": "high",
            "confidence": 0.95,
            "file": "src/example.py",
            "line": 12,
            "evidence": "Detected call to eval().",
            "recommendation": "Avoid eval().",
        },
        {
            "rule_id": "PY004",
            "title": "Operating system command execution",
            "severity": "medium",
            "confidence": 0.95,
            "file": "src/commands.py",
            "line": 8,
            "evidence": "Detected call to os.system().",
            "recommendation": "Prefer subprocess with argument lists.",
        },
        {
            "rule_id": "PY001",
            "title": "Invalid Python syntax",
            "severity": "info",
            "confidence": 1.0,
            "file": "src/broken.py",
            "line": 3,
            "evidence": "Invalid syntax.",
            "recommendation": "Fix the syntax error.",
        },
    ]

    report = build_sarif(findings)
    run = report["runs"][0]
    results = run["results"]

    assert len(results) == 3

    by_rule = {result["ruleId"]: result for result in results}

    assert by_rule["PY002"]["level"] == "error"
    assert by_rule["PY004"]["level"] == "warning"
    assert by_rule["PY001"]["level"] == "note"

    location = by_rule["PY002"]["locations"][0]["physicalLocation"]

    assert location["artifactLocation"]["uri"] == "src/example.py"
    assert location["region"]["startLine"] == 12
    assert by_rule["PY002"]["message"]["text"] == "Detected call to eval()."


def test_build_sarif_does_not_export_code_snippets_or_ai_review():
    findings = [
        {
            "rule_id": "PY006",
            "title": "Possible hardcoded secret",
            "severity": "high",
            "confidence": 0.75,
            "file": "settings.py",
            "line": 4,
            "evidence": (
                "A variable resembling a credential contains a string literal."
            ),
            "recommendation": (
                "Move secrets to environment variables or a secure secret manager."
            ),
            "code_snippet": 'API_KEY = "sensitive-value"',
        }
    ]

    report = build_sarif(findings)
    result = report["runs"][0]["results"][0]
    serialized = str(report)

    assert "sensitive-value" not in serialized
    assert "code_snippet" not in serialized
    assert "ai_review" not in serialized
    assert result["properties"]["confidence"] == 0.75
    assert "recommendation" in result["properties"]


def test_build_sarif_preserves_partial_pull_request_metadata():
    findings = [
        {
            "rule_id": "PY002",
            "title": "Dynamic code execution with eval()",
            "severity": "high",
            "confidence": 0.95,
            "file": "src/example.py",
            "line": 10,
            "evidence": "Detected call to eval().",
            "recommendation": "Avoid eval().",
        }
    ]

    properties = {
        "analysis_status": "partial",
        "pull_request": {
            "owner": "example",
            "repository": "project",
            "number": 42,
            "head_sha": "a" * 40,
        },
        "files": {
            "analyzed": 1,
            "skipped_non_python": 2,
            "skipped_removed": 1,
            "skipped_oversized": 1,
            "skipped_files": [
                {
                    "filename": "src/large.py",
                    "reason": "file_too_large",
                }
            ],
        },
    }

    report = build_sarif(findings, properties=properties)
    run_properties = report["runs"][0]["properties"]

    assert run_properties["analysis_status"] == "partial"
    assert run_properties["pull_request"]["number"] == 42
    assert run_properties["files"]["analyzed"] == 1
    assert run_properties["files"]["skipped_oversized"] == 1
    assert run_properties["files"]["skipped_files"][0]["reason"] == "file_too_large"


def test_build_sarif_handles_empty_findings():
    report = build_sarif([])

    assert report["runs"][0]["results"] == []
