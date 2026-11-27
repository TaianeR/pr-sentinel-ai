from typing import Any

from app.analyzers.python_analyzer import PythonAnalyzer
from app.risk.risk_engine import RiskEngine


class AnalysisService:
    """Coordinates code analysis and risk assessment."""

    def __init__(self) -> None:
        self.analyzer = PythonAnalyzer()
        self.risk_engine = RiskEngine()

    def analyze(self, source_code: str, filename: str = "unknown.py") -> dict[str, Any]:

        findings = self.analyzer.analyze(source_code=source_code, filename=filename)

        risk = self.risk_engine.calculate(findings)

        return {
            "filename": filename,
            "findings": findings,
            "risk": risk,
        }
