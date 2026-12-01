from typing import Any, Protocol


class AIProvider(Protocol):
    """Contract for AI-powered code review providers."""

    def review(
        self,
        findings: list[dict[str, Any]],
        risk: dict[str, Any],
    ) -> dict[str, Any]:
        """Generate explanations based on deterministic analysis results."""
        ...
