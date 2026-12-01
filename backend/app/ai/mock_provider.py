from typing import Any


class MockProvider:
    """Simulates AI-powered code review without external API calls."""

    def review(
        self,
        findings: list[dict[str, Any]],
        risk: dict[str, Any],
    ) -> dict[str, Any]:

        if not findings:
            return {
                "summary": "No issues were detected by the static analyzer.",
                "explanations": [],
                "recommendations": [
                    "Continue following secure coding practices.",
                    "Run automated tests before merging the pull request.",
                ],
                "provider": "mock",
            }

        explanations = []

        for finding in findings:
            explanations.append(
                {
                    "rule_id": finding.get("rule_id"),
                    "title": finding.get("title"),
                    "severity": finding.get("severity"),
                    "explanation": (
                        f"The static analyzer detected: "
                        f"{finding.get('title', 'a potential issue')}. "
                        "This finding should be reviewed in its code context."
                    ),
                    "recommendation": finding.get(
                        "recommendation",
                        "Review this code and apply appropriate safeguards.",
                    ),
                }
            )

        return {
            "summary": (
                f"The analysis detected {len(findings)} finding(s). "
                f"The calculated risk level is {risk.get('level', 'unknown')}."
            ),
            "explanations": explanations,
            "recommendations": [
                "Review each finding before merging the pull request.",
                "Validate proposed changes with automated tests.",
            ],
            "provider": "mock",
        }
