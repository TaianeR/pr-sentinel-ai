import logging
from typing import Any

from app.ai.input_guard import AIInputGuard
from app.ai.mock_provider import MockProvider
from app.ai.provider import AIProvider
from app.ai.review_validator import validate_ai_review
from app.analyzers.python_analyzer import PythonAnalyzer
from app.risk.risk_engine import RiskEngine

logger = logging.getLogger(__name__)


class AnalysisService:
    """Coordinates static analysis, risk assessment, and AI review."""

    def __init__(self, ai_provider: AIProvider | None = None) -> None:
        self.analyzer = PythonAnalyzer()
        self.risk_engine = RiskEngine()
        self.ai_provider = ai_provider if ai_provider is not None else MockProvider()

    def analyze(self, source_code: str, filename: str = "unknown.py") -> dict[str, Any]:
        findings = self.analyzer.analyze(
            source_code=source_code,
            filename=filename,
        )

        risk = self.risk_engine.calculate(findings)

        ai_review: dict[str, Any] = {
            "status": "unavailable",
            "provider": self.ai_provider.name,
            "summary": "AI review is temporarily unavailable.",
            "explanations": [],
            "recommendations": [],
        }

        try:
            safe_findings = AIInputGuard.prepare_findings(findings)
            safe_risk = AIInputGuard.prepare_risk(risk)

            raw_review = self.ai_provider.review(
                findings=safe_findings,
                risk=safe_risk,
            )

            validated_review = validate_ai_review(
                review=raw_review,
                findings=safe_findings,
                provider=self.ai_provider.name,
            )

            ai_review = {
                **validated_review.model_dump(),
                "status": "success",
            }

        # AI is optional; unexpected failures must not block deterministic analysis.
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "AI review failed. "
                "Deterministic analysis remains available. "
                "error_type=%s",
                type(exc).__name__,
            )

        return {
            "filename": filename,
            "findings": findings,
            "risk": risk,
            "ai_review": ai_review,
        }
