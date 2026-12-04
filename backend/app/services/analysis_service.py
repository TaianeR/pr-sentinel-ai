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

    MAX_AI_EXPLANATIONS = 100

    def __init__(self, ai_provider: AIProvider | None = None) -> None:
        self.analyzer = PythonAnalyzer()
        self.risk_engine = RiskEngine()
        self.ai_provider = ai_provider if ai_provider is not None else MockProvider()

    def _unavailable_ai_review(
        self,
        summary: str = "AI review is temporarily unavailable.",
    ) -> dict[str, Any]:
        """Return a consistent fallback when AI review is unavailable."""
        return {
            "status": "unavailable",
            "provider": self.ai_provider.name,
            "summary": summary,
            "explanations": [],
            "recommendations": [],
        }

    def _review_with_ai(
        self,
        findings: list[dict[str, Any]],
        risk: dict[str, Any],
        *,
        is_batch: bool = False,
    ) -> dict[str, Any]:
        """Generate and validate AI explanations without changing deterministic results."""
        ai_review = self._unavailable_ai_review()

        try:
            safe_findings = AIInputGuard.prepare_findings(findings)
            safe_risk = AIInputGuard.prepare_risk(risk)

            if len(safe_findings) > self.MAX_AI_EXPLANATIONS:
                return self._unavailable_ai_review(
                    summary=(
                        "AI review was skipped because the number of findings "
                        f"exceeds the limit of {self.MAX_AI_EXPLANATIONS} explanations. "
                        "All deterministic findings and risk results are preserved."
                    )
                )

            raw_review = self.ai_provider.review(
                findings=safe_findings,
                risk=safe_risk,
                is_batch=is_batch,
            )

            validated_review = validate_ai_review(
                review=raw_review,
                findings=safe_findings,
                provider=self.ai_provider.name,
                is_batch=is_batch,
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

        return ai_review

    def analyze(
        self,
        source_code: str,
        filename: str = "unknown.py",
    ) -> dict[str, Any]:
        """Analyze one Python file without changing the existing response contract."""
        findings = self.analyzer.analyze(
            source_code=source_code,
            filename=filename,
        )

        risk = self.risk_engine.calculate(findings)

        ai_review = self._review_with_ai(
            findings=findings,
            risk=risk,
        )

        return {
            "filename": filename,
            "findings": findings,
            "risk": risk,
            "ai_review": ai_review,
        }

    def analyze_batch(
        self,
        files: list[dict[str, str]],
    ) -> dict[str, Any]:
        """Analyze multiple Python files and calculate one aggregate risk."""

        if not files:
            raise ValueError("At least one file is required.")

        all_findings: list[dict[str, Any]] = []
        file_results: list[dict[str, Any]] = []

        for index, file_data in enumerate(files):
            source_code = file_data["source_code"]
            filename = file_data.get("filename", "unknown.py")
            file_id = f"file_{index}"

            findings = self.analyzer.analyze(
                source_code=source_code,
                filename=filename,
            )

            batch_findings = [
                {
                    **finding,
                    "file_id": file_id,
                }
                for finding in findings
            ]

            all_findings.extend(batch_findings)

            file_results.append(
                {
                    "file_id": file_id,
                    "filename": filename,
                    "findings": batch_findings,
                }
            )

        risk = self.risk_engine.calculate(all_findings)

        ai_review = self._review_with_ai(
            findings=all_findings,
            risk=risk,
            is_batch=True,
        )

        return {
            "files_analyzed": len(files),
            "files": file_results,
            "findings": all_findings,
            "risk": risk,
            "ai_review": ai_review,
        }
