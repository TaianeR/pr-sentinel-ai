from app.services.analysis_service import AnalysisService


def test_analysis_service_detects_risk():
    service = AnalysisService()

    result = service.analyze("result = eval(user_input)", "sample.py")

    assert result["filename"] == "sample.py"
    assert len(result["findings"]) == 1
    assert result["findings"][0]["rule_id"] == "PY002"
    assert result["risk"]["score"] == 24
    assert result["risk"]["level"] == "low"


def test_analysis_service_returns_zero_for_safe_code():
    service = AnalysisService()

    result = service.analyze("def add(a, b):\n    return a + b", "safe.py")

    assert result["findings"] == []
    assert result["risk"]["score"] == 0
    assert result["risk"]["level"] == "low"


def test_analysis_service_preserves_evidence_protection():
    service = AnalysisService()

    result = service.analyze("api_key = '123456789abcdef'", "config.py")

    finding = next(item for item in result["findings"] if item["rule_id"] == "PY006")

    assert "code_snippet" in finding
    assert "123456789abcdef" not in finding["code_snippet"]
