from collections import Counter
from typing import Any

from app.schemas.ai_review import AIReviewResponse, AIReviewResult


def validate_ai_review(
    review: AIReviewResponse,
    findings: list[dict[str, Any]],
    provider: str,
    *,
    is_batch: bool = False,
) -> AIReviewResult:
    """
    Validate AI explanations against deterministic findings.

    The AI cannot create, duplicate, omit, reclassify, or
    associate findings with the wrong file.
    """

    if is_batch:
        if any("file_id" not in finding for finding in findings):
            raise ValueError("All batch findings must contain a file_id.")

        if any(explanation.file_id is None for explanation in review.explanations):
            raise ValueError("All batch explanations must contain a file_id.")

    else:
        if any("file_id" in finding for finding in findings):
            raise ValueError("Single-file findings must not contain a file_id.")

        if any(explanation.file_id is not None for explanation in review.explanations):
            raise ValueError("Single-file explanations must not contain a file_id.")

    expected = Counter(
        (
            finding["rule_id"],
            finding["title"],
            finding["severity"],
            finding["line"],
            finding.get("file_id"),
        )
        for finding in findings
    )

    received = Counter(
        (
            explanation.rule_id,
            explanation.title,
            explanation.severity,
            explanation.line,
            explanation.file_id,
        )
        for explanation in review.explanations
    )

    if received != expected:
        raise ValueError("AI explanations do not match deterministic findings.")

    return AIReviewResult(
        **review.model_dump(),
        provider=provider,
    )
