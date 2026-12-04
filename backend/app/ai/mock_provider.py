from typing import Any

from app.schemas.ai_review import AIReviewResponse


class MockProvider:
    """Simulates AI-powered code review without external API calls."""

    name = "mock"

    def review(
        self,
        findings: list[dict[str, Any]],
        risk: dict[str, Any],
        *,
        is_batch: bool = False,
    ) -> AIReviewResponse:
        """Generate deterministic mock explanations."""

        if is_batch and not all("file_id" in finding for finding in findings):
            raise ValueError("All batch findings must contain a file_id.")

        if not is_batch and any("file_id" in finding for finding in findings):
            raise ValueError("Single-file findings must not contain a file_id.")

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
            explanation = {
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

            if is_batch:
                explanation["file_id"] = finding["file_id"]

            explanations.append(explanation)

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
