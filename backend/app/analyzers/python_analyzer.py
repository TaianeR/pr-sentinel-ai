import ast
import io
import re
import tokenize
from typing import Any


class PythonAnalyzer:
    """Detects potentially risky patterns in Python source code."""

    SECRET_NAME_PATTERN = re.compile(
        r"api[_-]?key|secret|password|token",
        re.IGNORECASE,
    )

    def analyze(
        self, source_code: str, filename: str = "unknown.py"
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []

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

        import_aliases = self._collect_import_aliases(tree)

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                finding = self._check_call(
                    node,
                    filename,
                    source_code,
                    import_aliases,
                )
                if finding:
                    findings.append(finding)

            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                findings.extend(
                    self._check_secret_assignment(
                        node,
                        filename,
                        source_code,
                    )
                )

        return findings

    @staticmethod
    def _collect_import_aliases(tree: ast.AST) -> dict[str, str]:
        """Map imported local names to their fully qualified names."""

        aliases: dict[str, str] = {}

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local_name = alias.asname or alias.name.split(".")[0]
                    imported_name = alias.name if alias.asname else local_name
                    aliases[local_name] = imported_name

            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""

                for alias in node.names:
                    if alias.name == "*":
                        continue

                    local_name = alias.asname or alias.name
                    aliases[local_name] = (
                        f"{module}.{alias.name}" if module else alias.name
                    )

        return aliases

    def _check_call(
        self,
        node: ast.Call,
        filename: str,
        source_code: str,
        import_aliases: dict[str, str],
    ) -> dict[str, Any] | None:
        function_name = self._get_function_name(node.func)

        root_name, separator, remaining_name = function_name.partition(".")

        if root_name in import_aliases:
            function_name = import_aliases[root_name]
            if separator:
                function_name = f"{function_name}.{remaining_name}"

        rules = {
            "eval": {
                "rule_id": "PY002",
                "title": "Dynamic code execution with eval()",
                "severity": "high",
                "recommendation": (
                    "Avoid eval(). Use safe parsing or explicit validation."
                ),
            },
            "builtins.eval": {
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
            "builtins.exec": {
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

    def _check_secret_assignment(
        self,
        node: ast.Assign | ast.AnnAssign | ast.NamedExpr,
        filename: str,
        source_code: str,
    ) -> list[dict[str, Any]]:
        """Detect credential-like variable names assigned string literals."""

        if isinstance(node, ast.Assign):
            targets = node.targets
            value = node.value
        else:
            targets = [node.target]
            value = node.value

        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return []

        if len(value.value) < 8:
            return []

        names: list[str] = []

        for target in targets:
            names.extend(self._get_target_names(target))

        if not any(self.SECRET_NAME_PATTERN.search(name) for name in names):
            return []

        return [
            {
                "rule_id": "PY006",
                "title": "Possible hardcoded secret",
                "severity": "high",
                "confidence": 0.75,
                "file": filename,
                "line": node.lineno,
                "evidence": (
                    "A variable resembling a credential contains a string literal."
                ),
                "code_snippet": self._safe_snippet(source_code, node.lineno),
                "recommendation": (
                    "Move secrets to environment variables or a secure secret manager."
                ),
            }
        ]

    @staticmethod
    def _get_target_names(target: ast.AST) -> list[str]:
        if isinstance(target, ast.Name):
            return [target.id]

        if isinstance(target, (ast.Tuple, ast.List)):
            names: list[str] = []
            for element in target.elts:
                names.extend(PythonAnalyzer._get_target_names(element))
            return names

        if isinstance(target, ast.Attribute):
            return [target.attr]

        return []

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
        """Redact strings and comments while preserving original line numbers."""

        source_lines = source_code.splitlines()

        if line_number < 1 or line_number > len(source_lines):
            return "[snippet unavailable]"

        try:
            target_line = source_lines[line_number - 1]
            replacements: list[tuple[int, int, str]] = []

            tokens = tokenize.generate_tokens(io.StringIO(source_code).readline)

            for token in tokens:
                if token.type not in {tokenize.STRING, tokenize.COMMENT}:
                    continue

                start_row, start_col = token.start
                end_row, end_col = token.end

                if not start_row <= line_number <= end_row:
                    continue

                if start_row == end_row:
                    begin = start_col
                    finish = end_col
                elif line_number == start_row:
                    begin = start_col
                    finish = len(target_line)
                elif line_number == end_row:
                    begin = 0
                    finish = end_col
                else:
                    begin = 0
                    finish = len(target_line)

                begin = max(0, begin)
                finish = min(finish, len(target_line))

                if begin >= finish:
                    continue

                replacement = "<redacted>" if token.type == tokenize.STRING else ""

                replacements.append((begin, finish, replacement))

            sanitized = target_line

            for begin, finish, replacement in sorted(replacements, reverse=True):
                sanitized = sanitized[:begin] + replacement + sanitized[finish:]

            return sanitized.strip()[:240]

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
