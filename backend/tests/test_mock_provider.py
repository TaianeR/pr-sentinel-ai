from app.ai.mock_provider import MockProvider


def test_mock_provider_without_findings():
    provider = MockProvider()

    result = provider.review(
        findings=[],
        risk={
            "score": 0,
            "level": "low",
        },
    )

    assert provider.name == "mock"
    assert result.explanations == []
    assert len(result.recommendations) > 0


def test_mock_provider_with_findings():
    provider = MockProvider()

    findings = [
        {
            "rule_id": "PY002",
            "title": "Dynamic code execution with eval()",
            "severity": "high",
            "recommendation": "Avoid eval().",
            "line": 10,
        }
    ]

    risk = {
        "score": 24,
        "level": "low",
    }

    result = provider.review(findings, risk)

    assert provider.name == "mock"
    assert len(result.explanations) == 1
    assert result.explanations[0].rule_id == "PY002"
    assert result.explanations[0].severity == "high"
    assert result.explanations[0].line == 10
    assert "24" not in result.summary
    assert "low" in result.summary
