from typing import Any
from urllib.parse import quote

SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"
)

RULES: list[dict[str, Any]] = [
    {
        "id": "PY001",
        "name": "invalid-python-syntax",
        "shortDescription": {"text": "Invalid Python syntax"},
        "fullDescription": {"text": "The Python source file contains a syntax error."},
        "defaultConfiguration": {"level": "note"},
    },
    {
        "id": "PY002",
        "name": "dynamic-code-execution-eval",
        "shortDescription": {"text": "Dynamic code execution with eval()"},
        "fullDescription": {
            "text": "Detects calls to eval(), which dynamically evaluate Python expressions."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "PY003",
        "name": "dynamic-code-execution-exec",
        "shortDescription": {"text": "Dynamic code execution with exec()"},
        "fullDescription": {
            "text": "Detects calls to exec(), which dynamically execute Python code."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "PY004",
        "name": "os-system-command-execution",
        "shortDescription": {"text": "Operating system command execution"},
        "fullDescription": {
            "text": "Detects calls to os.system() that execute operating system commands."
        },
        "defaultConfiguration": {"level": "warning"},
    },
    {
        "id": "PY005",
        "name": "unsafe-pickle-deserialization",
        "shortDescription": {"text": "Potentially unsafe deserialization"},
        "fullDescription": {
            "text": "Detects pickle.load() and pickle.loads(), which can execute code when processing untrusted data."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "PY006",
        "name": "possible-hardcoded-secret",
        "shortDescription": {"text": "Possible hardcoded secret"},
        "fullDescription": {
            "text": "Detects credential-like variable names assigned string literals. This heuristic does not confirm that the value is a valid or exposed secret."
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "PY007",
        "name": "subprocess-shell-true",
        "shortDescription": {"text": "Subprocess executed with shell=True"},
        "fullDescription": {
            "text": "Detects subprocess calls that explicitly enable shell=True."
        },
        "defaultConfiguration": {"level": "error"},
    },
]

SEVERITY_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

RULE_INDEX = {rule["id"]: index for index, rule in enumerate(RULES)}


def _artifact_uri(filename: str) -> str:
    normalized = filename.replace("\\", "/")
    return quote(normalized, safe="/-._~:")


def _build_artifacts(
    artifacts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build SARIF artifact entries from validated file metadata."""

    sarif_artifacts: list[dict[str, Any]] = []

    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise TypeError("Artifact metadata must be a dictionary.")

        filename = artifact.get("filename")
        analysis_status = artifact.get("analysis_status")
        skip_reason = artifact.get("skip_reason")

        if not isinstance(filename, str) or not filename.strip():
            raise ValueError("Artifact must contain a valid file path.")

        if not isinstance(analysis_status, str) or analysis_status not in {
            "analyzed",
            "skipped",
        }:
            raise ValueError("Artifact must contain a valid analysis status.")

        artifact_properties: dict[str, Any] = {
            "analysis_status": analysis_status,
        }

        if analysis_status == "skipped":
            if not isinstance(skip_reason, str) or not skip_reason.strip():
                raise ValueError("Skipped artifact must contain a skip reason.")

            artifact_properties["skip_reason"] = skip_reason

        elif skip_reason is not None:
            raise ValueError("Analyzed artifact cannot contain a skip reason.")

        sarif_artifacts.append(
            {
                "location": {
                    "uri": _artifact_uri(filename),
                },
                "properties": artifact_properties,
            }
        )

    return sarif_artifacts


def build_sarif(
    findings: list[dict[str, Any]],
    properties: dict[str, Any] | None = None,
    artifacts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Convert deterministic analyzer findings into SARIF 2.1.0."""

    results: list[dict[str, Any]] = []

    for finding in findings:
        rule_id = finding.get("rule_id")

        if rule_id not in RULE_INDEX:
            raise ValueError(f"Unsupported SARIF rule ID: {rule_id}")

        severity = finding.get("severity")
        level = SEVERITY_LEVELS.get(severity)

        if level is None:
            raise ValueError(f"Unsupported finding severity: {severity}")

        filename = finding.get("file")
        line = finding.get("line")
        evidence = finding.get("evidence")

        if not isinstance(filename, str) or not filename:
            raise ValueError("Finding must contain a valid file path.")

        if not isinstance(line, int) or isinstance(line, bool) or line < 1:
            raise ValueError("Finding must contain a valid positive line number.")

        if not isinstance(evidence, str) or not evidence:
            raise ValueError("Finding must contain evidence text.")

        result_properties: dict[str, Any] = {
            "severity": severity,
        }

        confidence = finding.get("confidence")
        if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
            result_properties["confidence"] = confidence

        recommendation = finding.get("recommendation")
        if isinstance(recommendation, str) and recommendation:
            result_properties["recommendation"] = recommendation

        title = finding.get("title")
        if isinstance(title, str) and title:
            result_properties["title"] = title

        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": RULE_INDEX[rule_id],
                "level": level,
                "message": {"text": evidence},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": _artifact_uri(filename),
                            },
                            "region": {
                                "startLine": line,
                            },
                        }
                    }
                ],
                "properties": result_properties,
            }
        )

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "PR Sentinel AI",
                "semanticVersion": "0.1.0",
                "rules": [rule.copy() for rule in RULES],
            }
        },
        "results": results,
    }

    if artifacts is not None:
        run["artifacts"] = _build_artifacts(artifacts)

    if properties:
        run["properties"] = properties.copy()

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }
