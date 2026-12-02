from collections import Counter
from typing import Any

from app.schemas.ai_review import AIReviewResponse, AIReviewResult


def validate_ai_review(
    review: AIReviewResponse,
    findings: list[dict[str, Any]],
    provider: str,
) -> AIReviewResult:
    """
    Validate AI explanations against deterministic findings.

    The AI cannot create, duplicate, omit, or reclassify findings.
    Each explanation must reference the exact finding and line.
    """

    expected = Counter(
        (
            finding["rule_id"],
            finding["title"],
            finding["severity"],
            finding["line"],
        )
        for finding in findings
    )

    received = Counter(
        (
            explanation.rule_id,
            explanation.title,
            explanation.severity,
            explanation.line,
        )
        for explanation in review.explanations
    )

    if received != expected:
        raise ValueError("AI explanations do not match deterministic findings.")

    return AIReviewResult(
        **review.model_dump(),
        provider=provider,
    )
