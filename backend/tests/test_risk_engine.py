from app.risk.risk_engine import RiskEngine


def test_empty_findings_returns_zero_risk():
    engine = RiskEngine()

    result = engine.calculate([])

    assert result["score"] == 0
    assert result["level"] == "low"
    assert result["total_findings"] == 0


def test_high_severity_finding():
    engine = RiskEngine()

    findings = [{"severity": "high"}]

    result = engine.calculate(findings)

    assert result["score"] == 25
    assert result["level"] == "high"


def test_multiple_findings_increase_risk():
    engine = RiskEngine()

    findings = [
        {"severity": "high"},
        {"severity": "high"},
        {"severity": "medium"},
    ]

    result = engine.calculate(findings)

    assert result["score"] == 62
    assert result["level"] == "high"


def test_score_never_exceeds_100():
    engine = RiskEngine()

    findings = [{"severity": "critical"} for _ in range(10)]

    result = engine.calculate(findings)

    assert result["score"] == 100


def test_unknown_severity_is_treated_as_info():
    engine = RiskEngine()

    result = engine.calculate([{"severity": "unknown"}])

    assert result["score"] == 0
    assert result["breakdown"]["info"] == 1


def test_duplicate_findings_are_counted_once():
    engine = RiskEngine()

    finding = {
        "rule_id": "PY002",
        "severity": "high",
        "confidence": 0.95,
        "file": "example.py",
        "line": 10,
    }

    result = engine.calculate(
        [
            finding,
            finding.copy(),
        ]
    )

    assert result["total_findings"] == 1
    assert result["score"] == 24
    assert result["level"] == "high"


def test_different_rules_on_same_line_are_counted():
    engine = RiskEngine()

    findings = [
        {
            "rule_id": "PY002",
            "severity": "high",
            "confidence": 0.95,
            "file": "example.py",
            "line": 10,
        },
        {
            "rule_id": "PY003",
            "severity": "high",
            "confidence": 0.95,
            "file": "example.py",
            "line": 10,
        },
    ]

    result = engine.calculate(findings)

    assert result["total_findings"] == 2
    assert result["score"] == 48


def test_confidence_reduces_risk_score():
    engine = RiskEngine()

    result = engine.calculate(
        [
            {
                "severity": "high",
                "confidence": 0.50,
            }
        ]
    )

    assert result["score"] == 12
    assert result["level"] == "high"


def test_invalid_confidence_uses_default_value():
    engine = RiskEngine()

    result = engine.calculate(
        [
            {
                "severity": "high",
                "confidence": 1.5,
            }
        ]
    )

    assert result["score"] == 25


def test_incomplete_identity_does_not_remove_findings():
    engine = RiskEngine()

    findings = [
        {"severity": "high"},
        {"severity": "medium"},
    ]

    result = engine.calculate(findings)

    assert result["total_findings"] == 2
    assert result["score"] == 37


def test_critical_finding_sets_critical_level():
    engine = RiskEngine()

    result = engine.calculate([{"severity": "critical", "confidence": 0.5}])

    assert result["score"] == 20
    assert result["level"] == "critical"


def test_same_finding_in_different_files_is_counted_separately():
    engine = RiskEngine()

    findings = [
        {
            "rule_id": "PY002",
            "severity": "high",
            "confidence": 0.95,
            "file": "src/first.py",
            "line": 10,
        },
        {
            "rule_id": "PY002",
            "severity": "high",
            "confidence": 0.95,
            "file": "src/second.py",
            "line": 10,
        },
    ]

    result = engine.calculate(findings)

    assert result["total_findings"] == 2
    assert result["score"] == 48
    assert result["level"] == "high"
    assert result["breakdown"]["high"] == 2
