import pytest
from app.schemas.ai_review import (
    AIExplanation,
    AIReviewResponse,
    AIReviewResult,
)
from pydantic import ValidationError


def valid_explanation():
    return {
        "rule_id": "PY002",
        "title": "Dynamic code execution with eval()",
        "severity": "high",
        "line": 10,
        "explanation": "The code uses eval() to execute dynamic input.",
        "recommendation": "Avoid eval() and use safe parsing.",
    }


def valid_review():
    return {
        "summary": "One potential security issue was detected.",
        "explanations": [valid_explanation()],
        "recommendations": ["Review the finding before merging."],
    }


def test_ai_explanation_accepts_valid_data():
    result = AIExplanation.model_validate(valid_explanation())

    assert result.rule_id == "PY002"
    assert result.severity == "high"


def test_ai_explanation_rejects_invalid_severity():
    data = valid_explanation()
    data["severity"] = "extreme"

    with pytest.raises(ValidationError):
        AIExplanation.model_validate(data)


def test_ai_explanation_rejects_extra_fields():
    data = valid_explanation()
    data["risk_score"] = 100

    with pytest.raises(ValidationError):
        AIExplanation.model_validate(data)


def test_ai_review_response_accepts_valid_data():
    result = AIReviewResponse.model_validate(valid_review())

    assert len(result.explanations) == 1
    assert result.recommendations


def test_ai_review_response_rejects_missing_summary():
    data = valid_review()
    del data["summary"]

    with pytest.raises(ValidationError):
        AIReviewResponse.model_validate(data)


def test_ai_review_response_rejects_too_many_explanations():
    data = valid_review()
    data["explanations"] = [valid_explanation()] * 101

    with pytest.raises(ValidationError):
        AIReviewResponse.model_validate(data)


def test_ai_review_result_requires_provider():
    data = valid_review()

    with pytest.raises(ValidationError):
        AIReviewResult.model_validate(data)


def test_ai_review_result_accepts_valid_provider():
    data = valid_review()
    data["provider"] = "mock"

    result = AIReviewResult.model_validate(data)

    assert result.provider == "mock"
