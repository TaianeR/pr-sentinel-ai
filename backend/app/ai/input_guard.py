import re
from types import MappingProxyType
from typing import Any, ClassVar


class AIInputGuard:
    """
    Validates and minimizes data before it reaches an AI provider.

    Untrusted finding fields are never forwarded directly.
    Trusted metadata is reconstructed from an immutable rule catalog.
    """

    RULE_CATALOG: ClassVar[MappingProxyType] = MappingProxyType(
        {
            "PY001": MappingProxyType(
                {
                    "title": "Invalid Python syntax",
                    "severity": "info",
                    "recommendation": (
                        "Fix the syntax error before analyzing this file."
                    ),
                }
            ),
            "PY002": MappingProxyType(
                {
                    "title": "Dynamic code execution with eval()",
                    "severity": "high",
                    "recommendation": (
                        "Avoid eval(). Use safe parsing or explicit validation."
                    ),
                }
            ),
            "PY003": MappingProxyType(
                {
                    "title": "Dynamic code execution with exec()",
                    "severity": "high",
                    "recommendation": (
                        "Avoid exec() with untrusted or externally controlled input."
                    ),
                }
            ),
            "PY004": MappingProxyType(
                {
                    "title": "Operating system command execution",
                    "severity": "medium",
                    "recommendation": (
                        "Prefer subprocess with argument lists and validated inputs."
                    ),
                }
            ),
            "PY005": MappingProxyType(
                {
                    "title": "Potentially unsafe deserialization",
                    "severity": "high",
                    "recommendation": (
                        "Never deserialize pickle data from untrusted sources."
                    ),
                }
            ),
            "PY006": MappingProxyType(
                {
                    "title": "Possible hardcoded secret",
                    "severity": "high",
                    "recommendation": (
                        "Move secrets to environment variables or "
                        "a secure secret manager."
                    ),
                }
            ),
            "PY007": MappingProxyType(
                {
                    "title": "Subprocess executed with shell=True",
                    "severity": "high",
                    "recommendation": (
                        "Avoid shell=True when possible. Pass commands "
                        "as argument lists and validate inputs."
                    ),
                }
            ),
        }
    )

    VALID_LEVELS: ClassVar[frozenset[str]] = frozenset(
        {"low", "medium", "high", "critical"}
    )

    VALID_SEVERITIES: ClassVar[frozenset[str]] = frozenset(
        {"critical", "high", "medium", "low", "info"}
    )

    FILE_ID_PATTERN: ClassVar[re.Pattern[str]] = re.compile(r"file_(0|[1-9][0-9]*)\Z")

    @classmethod
    def prepare_findings(
        cls,
        findings: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """
        Rebuild findings using trusted metadata.

        Untrusted fields such as evidence, code snippets, filenames,
        titles and recommendations are deliberately excluded.
        Only internally generated file identifiers are preserved.
        """

        safe_findings = []

        if not isinstance(findings, list):
            return safe_findings

        for finding in findings:
            if not isinstance(finding, dict):
                continue

            rule_id = finding.get("rule_id")

            if not isinstance(rule_id, str):
                continue

            trusted_rule = cls.RULE_CATALOG.get(rule_id)

            if trusted_rule is None:
                continue

            line = finding.get("line")

            if type(line) is not int or line < 1:
                continue

            safe_finding = {
                "rule_id": rule_id,
                "title": trusted_rule["title"],
                "severity": trusted_rule["severity"],
                "recommendation": trusted_rule["recommendation"],
                "line": line,
            }

            if "file_id" in finding:
                file_id = finding["file_id"]

                if (
                    not isinstance(file_id, str)
                    or cls.FILE_ID_PATTERN.fullmatch(file_id) is None
                ):
                    continue

                safe_finding["file_id"] = file_id

            safe_findings.append(safe_finding)

        return safe_findings

    @classmethod
    def prepare_risk(
        cls,
        risk: dict[str, Any],
    ) -> dict[str, Any]:
        """Validate and copy only expected deterministic risk fields."""

        if not isinstance(risk, dict):
            raise TypeError("Invalid risk data.")

        score = risk.get("score")
        level = risk.get("level")
        total_findings = risk.get("total_findings")
        breakdown = risk.get("breakdown")

        if type(score) is not int or not 0 <= score <= 100:
            raise ValueError("Invalid risk score.")

        if not isinstance(level, str) or level not in cls.VALID_LEVELS:
            raise ValueError("Invalid risk level.")

        if type(total_findings) is not int or total_findings < 0:
            raise ValueError("Invalid finding count.")

        if not isinstance(breakdown, dict):
            raise TypeError("Invalid risk breakdown.")

        if set(breakdown) - cls.VALID_SEVERITIES:
            raise ValueError("Unknown severity in risk breakdown.")

        safe_breakdown = {}

        for severity in cls.VALID_SEVERITIES:
            count = breakdown.get(severity, 0)

            if type(count) is not int or count < 0:
                raise ValueError("Invalid severity count.")

            safe_breakdown[severity] = count

        if sum(safe_breakdown.values()) != total_findings:
            raise ValueError("Risk breakdown does not match total findings.")

        return {
            "score": score,
            "level": level,
            "total_findings": total_findings,
            "breakdown": safe_breakdown,
        }
