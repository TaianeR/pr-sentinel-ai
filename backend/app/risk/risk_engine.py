from typing import Any, ClassVar


class RiskEngine:
    """
    Calculates a transparent heuristic risk score.

    Findings are deduplicated and weighted by confidence.
    The final risk level also considers the highest finding severity.
    The score is not a confirmed vulnerability rating.
    """

    SEVERITY_WEIGHTS: ClassVar[dict[str, int]] = {
        "critical": 40,
        "high": 25,
        "medium": 12,
        "low": 5,
        "info": 0,
    }

    LEVEL_RANK: ClassVar[dict[str, int]] = {
        "low": 0,
        "medium": 1,
        "high": 2,
        "critical": 3,
    }

    MAX_SCORE = 100
    DEFAULT_CONFIDENCE = 1.0

    def calculate(self, findings: list[dict[str, Any]]) -> dict[str, Any]:
        unique_findings = self._deduplicate(findings)

        breakdown = {severity: 0 for severity in self.SEVERITY_WEIGHTS}

        total_weight = 0.0
        highest_severity = "info"

        for finding in unique_findings:
            severity = self._normalize_severity(finding.get("severity", "info"))

            confidence = self._normalize_confidence(
                finding.get("confidence", self.DEFAULT_CONFIDENCE)
            )

            breakdown[severity] += 1

            total_weight += self.SEVERITY_WEIGHTS[severity] * confidence

            if self._severity_rank(severity) > self._severity_rank(highest_severity):
                highest_severity = severity

        score = min(round(total_weight), self.MAX_SCORE)

        if score >= 75:
            score_level = "critical"
        elif score >= 50:
            score_level = "high"
        elif score >= 25:
            score_level = "medium"
        else:
            score_level = "low"

        severity_level = highest_severity if highest_severity != "info" else "low"

        level = max(
            (score_level, severity_level),
            key=lambda item: self.LEVEL_RANK[item],
        )

        return {
            "score": score,
            "level": level,
            "total_findings": len(unique_findings),
            "breakdown": breakdown,
        }

    @classmethod
    def _severity_rank(cls, severity: str) -> int:
        if severity == "info":
            return -1

        return cls.LEVEL_RANK.get(severity, -1)

    @staticmethod
    def _normalize_severity(severity: Any) -> str:
        if not isinstance(severity, str):
            return "info"

        normalized = severity.lower()

        if normalized not in RiskEngine.SEVERITY_WEIGHTS:
            return "info"

        return normalized

    @staticmethod
    def _normalize_confidence(confidence: Any) -> float:
        try:
            value = float(confidence)
        except (TypeError, ValueError):
            return RiskEngine.DEFAULT_CONFIDENCE

        if not 0.0 <= value <= 1.0:
            return RiskEngine.DEFAULT_CONFIDENCE

        return value

    @staticmethod
    def _deduplicate(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        unique = []
        seen = set()

        for finding in findings:
            rule_id = finding.get("rule_id")
            filename = finding.get("file")
            line = finding.get("line")

            # Without a complete identity, do not assume a duplicate.
            if not rule_id or not filename or line is None:
                unique.append(finding)
                continue

            identity = (rule_id, filename, line)

            if identity in seen:
                continue

            seen.add(identity)
            unique.append(finding)

        return unique
