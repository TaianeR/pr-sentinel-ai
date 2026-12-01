import ast
import io
import re
import tokenize
from typing import Any


class PythonAnalyzer:
    """Detects potentially risky patterns in Python source code."""

    SECRET_PATTERN = re.compile(
        r"""(?i)\b(api[_-]?key|secret|password|token)\b\s*[:=]\s*['"][^'"]{8,}['"]"""
    )

    def analyze(
        self, source_code: str, filename: str = "unknown.py"
    ) -> list[dict[str, Any]]:

        findings = []

        try:
            tree = ast.parse(source_code)
        except SyntaxError as error:
            return [
                {
                    "rule_id": "PY001",
                    "title": "Invalid Python syntax",
                    "severity": "info",
                    "confidence": 1.0,
                    "file": filename,
                    "line": error.lineno or 1,
                    "evidence": error.msg,
                    "recommendation": (
                        "Fix the syntax error before analyzing this file."
                    ),
                }
            ]

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                finding = self._check_call(node, filename, source_code)
                if finding:
                    findings.append(finding)

        for line_number, line in enumerate(source_code.splitlines(), start=1):
            if self.SECRET_PATTERN.search(line):
                findings.append(
                    {
                        "rule_id": "PY006",
                        "title": "Possible hardcoded secret",
                        "severity": "high",
                        "confidence": 0.75,
                        "file": filename,
                        "line": line_number,
                        "evidence": (
                            "A variable resembling a credential contains "
                            "a string literal."
                        ),
                        "code_snippet": self._safe_snippet(source_code, line_number),
                        "recommendation": (
                            "Move secrets to environment variables or "
                            "a secure secret manager."
                        ),
                    }
                )

        return findings

    def _check_call(
        self, node: ast.Call, filename: str, source_code: str
    ) -> dict[str, Any] | None:

        function_name = self._get_function_name(node.func)

        rules = {
            "eval": {
                "rule_id": "PY002",
                "title": "Dynamic code execution with eval()",
                "severity": "high",
                "recommendation": (
                    "Avoid eval(). Use safe parsing or explicit validation."
                ),
            },
            "exec": {
                "rule_id": "PY003",
                "title": "Dynamic code execution with exec()",
                "severity": "high",
                "recommendation": (
                    "Avoid exec() with untrusted or externally controlled input."
                ),
            },
            "os.system": {
                "rule_id": "PY004",
                "title": "Operating system command execution",
                "severity": "medium",
                "recommendation": (
                    "Prefer subprocess with argument lists and validated inputs."
                ),
            },
            "pickle.loads": {
                "rule_id": "PY005",
                "title": "Potentially unsafe deserialization",
                "severity": "high",
                "recommendation": (
                    "Never deserialize pickle data from untrusted sources."
                ),
            },
            "pickle.load": {
                "rule_id": "PY005",
                "title": "Potentially unsafe deserialization",
                "severity": "high",
                "recommendation": (
                    "Never deserialize pickle data from untrusted sources."
                ),
            },
        }

        if function_name in {
            "subprocess.run",
            "subprocess.call",
            "subprocess.Popen",
        }:
            shell_enabled = any(
                keyword.arg == "shell"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in node.keywords
            )

            if shell_enabled:
                return self._build_finding(
                    {
                        "rule_id": "PY007",
                        "title": "Subprocess executed with shell=True",
                        "severity": "high",
                        "recommendation": (
                            "Avoid shell=True when possible. Pass commands "
                            "as argument lists and validate inputs."
                        ),
                    },
                    filename,
                    node.lineno,
                    "A subprocess call explicitly enables shell=True.",
                    source_code,
                )

        rule = rules.get(function_name)

        if not rule:
            return None

        return self._build_finding(
            rule,
            filename,
            node.lineno,
            f"Detected call to {function_name}().",
            source_code,
        )

    @staticmethod
    def _get_function_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id

        if isinstance(node, ast.Attribute):
            parent = PythonAnalyzer._get_function_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr

        return ""

    @staticmethod
    def _safe_snippet(source_code: str, line_number: int) -> str:
        """Return a code snippet with strings and comments redacted."""

        lines = source_code.splitlines()

        if line_number < 1 or line_number > len(lines):
            return "[snippet unavailable]"

        try:
            tokens = tokenize.generate_tokens(io.StringIO(source_code).readline)
            safe_tokens = []

            for token in tokens:
                if token.type == tokenize.STRING:
                    token = token._replace(string='"<redacted>"')
                elif token.type == tokenize.COMMENT:
                    token = token._replace(string="# comment redacted")

                safe_tokens.append(token)

            sanitized_source = tokenize.untokenize(safe_tokens)
            sanitized_lines = sanitized_source.splitlines()

            if line_number > len(sanitized_lines):
                return "[snippet unavailable]"

            return sanitized_lines[line_number - 1].strip()[:240]

        except (
            tokenize.TokenError,
            IndentationError,
            RuntimeError,
            ValueError,
            TypeError,
        ):
            return "[snippet omitted for safety]"

    @staticmethod
    def _build_finding(
        rule: dict[str, str],
        filename: str,
        line: int,
        evidence: str,
        source_code: str,
    ) -> dict[str, Any]:

        return {
            **rule,
            "confidence": 0.95,
            "file": filename,
            "line": line,
            "evidence": evidence,
            "code_snippet": PythonAnalyzer._safe_snippet(source_code, line),
        }
