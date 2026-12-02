import pytest
from app.ai.review_validator import validate_ai_review
from app.schemas.ai_review import AIReviewResponse


def valid_finding():
    return {
        "rule_id": "PY002",
        "title": "Dynamic code execution with eval()",
        "severity": "high",
        "line": 10,
    }


def valid_review():
    return AIReviewResponse(
        summary="One potential security issue was detected.",
        explanations=[
            {
                "rule_id": "PY002",
                "title": "Dynamic code execution with eval()",
                "severity": "high",
                "line": 10,
                "explanation": "The code uses eval() to execute dynamic input.",
                "recommendation": "Avoid eval() and use safe parsing.",
            }
        ],
        recommendations=["Review the finding before merging."],
    )


def test_validator_accepts_matching_findings():
    result = validate_ai_review(
        review=valid_review(),
        findings=[valid_finding()],
        provider="mock",
    )

    assert result.provider == "mock"
    assert len(result.explanations) == 1


def test_validator_rejects_invented_findings():
    review = valid_review()
    review.explanations[0].rule_id = "PY999"

    with pytest.raises(ValueError, match="do not match"):
        validate_ai_review(review, [valid_finding()], "mock")


def test_validator_rejects_severity_changes():
    review = valid_review()
    review.explanations[0].severity = "critical"

    with pytest.raises(ValueError, match="do not match"):
        validate_ai_review(review, [valid_finding()], "mock")


def test_validator_rejects_line_changes():
    review = valid_review()
    review.explanations[0].line = 25

    with pytest.raises(ValueError, match="do not match"):
        validate_ai_review(review, [valid_finding()], "mock")


def test_validator_rejects_duplicated_explanations():
    review = valid_review()
    review.explanations.append(review.explanations[0].model_copy())

    with pytest.raises(ValueError, match="do not match"):
        validate_ai_review(review, [valid_finding()], "mock")


def test_validator_rejects_omitted_findings():
    second_finding = {
        "rule_id": "PY003",
        "title": "Dynamic code execution with exec()",
        "severity": "high",
        "line": 20,
    }

    with pytest.raises(ValueError, match="do not match"):
        validate_ai_review(
            review=valid_review(),
            findings=[valid_finding(), second_finding],
            provider="mock",
        )


def test_validator_accepts_repeated_matching_findings():
    first = valid_finding()
    second = {**valid_finding(), "line": 25}

    second_explanation = valid_review().explanations[0].model_copy(update={"line": 25})

    review = AIReviewResponse(
        summary="Two findings were detected.",
        explanations=[
            valid_review().explanations[0],
            second_explanation,
        ],
        recommendations=["Review both occurrences."],
    )

    result = validate_ai_review(
        review=review,
        findings=[first, second],
        provider="mock",
    )

    assert len(result.explanations) == 2


def test_validator_rejects_invalid_provider():
    with pytest.raises(ValueError):
        validate_ai_review(
            review=valid_review(),
            findings=[valid_finding()],
            provider="",
        )
