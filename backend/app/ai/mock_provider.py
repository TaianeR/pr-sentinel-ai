from typing import Any

from app.schemas.ai_review import AIReviewResponse


class MockProvider:
    """Simulates AI-powered code review without external API calls."""

    name = "mock"

    def review(
        self,
        findings: list[dict[str, Any]],
        risk: dict[str, Any],
    ) -> AIReviewResponse:
        if not findings:
            return AIReviewResponse(
                summary="No issues were detected by the static analyzer.",
                explanations=[],
                recommendations=[
                    "Continue following secure coding practices.",
                    "Run automated tests before merging the pull request.",
                ],
            )

        explanations = []

        for finding in findings:
            explanations.append(
                {
                    "rule_id": finding["rule_id"],
                    "title": finding["title"],
                    "severity": finding["severity"],
                    "line": finding["line"],
                    "explanation": (
                        f"The static analyzer detected: "
                        f"{finding['title']}. "
                        "This finding should be reviewed in its code context."
                    ),
                    "recommendation": finding["recommendation"],
                }
            )

        return AIReviewResponse(
            summary=(
                f"The analysis detected {len(findings)} finding(s). "
                f"The calculated risk level is {risk.get('level', 'unknown')}."
            ),
            explanations=explanations,
            recommendations=[
                "Review each finding before merging the pull request.",
                "Validate proposed changes with automated tests.",
            ],
        )
