from typing import Any

from app.ai.input_guard import AIInputGuard
from app.ai.mock_provider import MockProvider
from app.ai.provider import AIProvider
from app.analyzers.python_analyzer import PythonAnalyzer
from app.risk.risk_engine import RiskEngine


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

        safe_findings = AIInputGuard.prepare_findings(findings)
        safe_risk = AIInputGuard.prepare_risk(risk)

        ai_review = self.ai_provider.review(
            findings=safe_findings,
            risk=safe_risk,
        )

        return {
            "filename": filename,
            "findings": findings,
            "risk": risk,
            "ai_review": ai_review,
        }
