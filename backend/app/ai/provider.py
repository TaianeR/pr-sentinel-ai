from typing import Any, Protocol

from app.schemas.ai_review import AIReviewResponse


class AIProvider(Protocol):
    """Contract for AI-powered code review providers."""

    @property
    def name(self) -> str:
        """Return the trusted provider identifier."""
        ...

    def review(
        self,
        findings: list[dict[str, Any]],
        risk: dict[str, Any],
        *,
        is_batch: bool = False,
    ) -> AIReviewResponse:
        """Generate structured explanations based on deterministic results."""
        ...
