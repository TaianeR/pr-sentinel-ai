import ast
import io
import re
import tokenize
from typing import Any


class _ScopeInfo:
    """Stores imports and local bindings for one lexical scope."""

    def __init__(
        self,
        parent: "_ScopeInfo | None",
        aliases: dict[str, str],
        bound_names: set[str],
        kind: str,
    ) -> None:
        self.parent = parent
        self.aliases = aliases
        self.bound_names = bound_names
        self.kind = kind

    def visible_aliases(self) -> dict[str, str]:
        visible = self.parent.visible_aliases() if self.parent is not None else {}

        for name in self.bound_names:
            visible.pop(name, None)

        visible.update(self.aliases)
        return visible


class _ScopeCollector(ast.NodeVisitor):
    """Collects imports and bindings without entering nested scopes."""

    def __init__(self) -> None:
        self.alias_candidates: dict[str, set[str]] = {}
        self.bound_names: set[str] = set()
        self.non_import_bindings: set[str] = set()
        self.global_names: set[str] = set()
        self.nonlocal_names: set[str] = set()

    def _bind(self, name: str) -> None:
        self.bound_names.add(name)
        self.non_import_bindings.add(name)

    def _add_import(self, local_name: str, imported_name: str) -> None:
        self.bound_names.add(local_name)
        self.alias_candidates.setdefault(local_name, set()).add(imported_name)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self._bind(node.id)

    def visit_arg(self, node: ast.arg) -> None:
        self._bind(node.arg)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local_name = alias.asname or alias.name.split(".")[0]
            imported_name = alias.name if alias.asname else local_name
            self._add_import(local_name, imported_name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""

        for alias in node.names:
            if alias.name == "*":
                continue

            local_name = alias.asname or alias.name
            imported_name = f"{module}.{alias.name}" if module else alias.name
            self._add_import(local_name, imported_name)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._bind(node.name)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._bind(node.name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._bind(node.name)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_Global(self, node: ast.Global) -> None:
        self.global_names.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.nonlocal_names.update(node.names)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self._bind(node.name)
        self.generic_visit(node)

    def _visit_comprehension_generators(
        self,
        generators: list[ast.comprehension],
    ) -> None:
        for generator in generators:
            self.visit(generator.iter)
            for condition in generator.ifs:
                self.visit(condition)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension_generators(node.generators)
        self.visit(node.elt)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension_generators(node.generators)
        self.visit(node.elt)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension_generators(node.generators)
        self.visit(node.elt)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension_generators(node.generators)
        self.visit(node.key)
        self.visit(node.value)

    def build_scope(
        self,
        parent: _ScopeInfo | None,
        body: list[ast.stmt],
        kind: str,
        arguments: ast.arguments | None = None,
    ) -> _ScopeInfo:
        if arguments is not None:
            all_arguments = (
                arguments.posonlyargs + arguments.args + arguments.kwonlyargs
            )

            for argument in all_arguments:
                self._bind(argument.arg)

            if arguments.vararg:
                self._bind(arguments.vararg.arg)

            if arguments.kwarg:
                self._bind(arguments.kwarg.arg)

        for statement in body:
            self.visit(statement)

        external_names = self.global_names | self.nonlocal_names
        external_bindings = self.bound_names & external_names

        aliases: dict[str, str] = {}

        for name, candidates in self.alias_candidates.items():
            if name in self.non_import_bindings:
                continue

            if name in external_names:
                continue

            # Do not guess when multiple imports can bind the same name.
            if len(candidates) != 1:
                continue

            aliases[name] = next(iter(candidates))

        return _ScopeInfo(
            parent=parent,
            aliases=aliases,
            bound_names=self.bound_names | external_bindings,
            kind=kind,
        )


class _ScopedCallVisitor(ast.NodeVisitor):
    """Analyzes calls using aliases visible in their lexical scope."""

    def __init__(
        self,
        analyzer: "PythonAnalyzer",
        filename: str,
        source_code: str,
        scope: _ScopeInfo,
    ) -> None:
        self.analyzer = analyzer
        self.filename = filename
        self.source_code = source_code
        self.scope = scope
        self.findings: list[dict[str, Any]] = []

    def visit_Call(self, node: ast.Call) -> None:
        finding = self.analyzer._check_call(
            node,
            self.filename,
            self.source_code,
            self.scope.visible_aliases(),
        )

        if finding:
            self.findings.append(finding)

        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def _enclosing_lexical_scope(self) -> _ScopeInfo | None:
        """Skip class namespaces when resolving enclosing lexical scopes."""

        parent = self.scope

        while parent is not None and parent.kind == "class":
            parent = parent.parent

        return parent

    def _visit_function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)

        self.visit(node.args)

        if node.returns:
            self.visit(node.returns)

        parent = self._enclosing_lexical_scope()

        collector = _ScopeCollector()
        function_scope = collector.build_scope(
            parent,
            node.body,
            "function",
            node.args,
        )

        previous_scope = self.scope
        self.scope = function_scope

        try:
            for statement in node.body:
                self.visit(statement)
        finally:
            self.scope = previous_scope

    def visit_Lambda(self, node: ast.Lambda) -> None:
        # Lambda defaults are evaluated in the enclosing scope.
        for default in node.args.defaults:
            self.visit(default)

        for default in node.args.kw_defaults:
            if default is not None:
                self.visit(default)

        argument_names = {
            argument.arg
            for argument in (
                node.args.posonlyargs + node.args.args + node.args.kwonlyargs
            )
        }

        if node.args.vararg:
            argument_names.add(node.args.vararg.arg)

        if node.args.kwarg:
            argument_names.add(node.args.kwarg.arg)

        lambda_scope = _ScopeInfo(
            parent=self.scope,
            aliases={},
            bound_names=argument_names,
            kind="function",
        )

        previous_scope = self.scope
        self.scope = lambda_scope

        try:
            self.visit(node.body)
        finally:
            self.scope = previous_scope

    @staticmethod
    def _comprehension_target_names(target: ast.expr) -> set[str]:
        return {
            node.id
            for node in ast.walk(target)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
        }

    def _visit_comprehension(
        self,
        node: (ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp),
    ) -> None:
        if not node.generators:
            return

        # The first iterable is evaluated in the enclosing scope.
        self.visit(node.generators[0].iter)

        comprehension_scope = _ScopeInfo(
            parent=self.scope,
            aliases={},
            bound_names=set(),
            kind="comprehension",
        )

        previous_scope = self.scope
        self.scope = comprehension_scope

        try:
            for index, generator in enumerate(node.generators):
                if index > 0:
                    self.visit(generator.iter)

                self.scope.bound_names.update(
                    self._comprehension_target_names(generator.target)
                )

                for condition in generator.ifs:
                    self.visit(condition)

            if isinstance(node, ast.DictComp):
                self.visit(node.key)
                self.visit(node.value)
            else:
                self.visit(node.elt)
        finally:
            self.scope = previous_scope

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)

        for base in node.bases:
            self.visit(base)

        for keyword in node.keywords:
            self.visit(keyword.value)

        collector = _ScopeCollector()
        class_scope = collector.build_scope(
            self._enclosing_lexical_scope(),
            node.body,
            "class",
        )

        previous_scope = self.scope
        self.scope = class_scope

        try:
            for statement in node.body:
                self.visit(statement)
        finally:
            self.scope = previous_scope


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

        collector = _ScopeCollector()
        module_scope = collector.build_scope(
            None,
            tree.body,
            "module",
        )

        call_visitor = _ScopedCallVisitor(
            self,
            filename,
            source_code,
            module_scope,
        )
        call_visitor.visit(tree)
        findings.extend(call_visitor.findings)

        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                findings.extend(
                    self._check_secret_assignment(
                        node,
                        filename,
                        source_code,
                    )
                )

        return findings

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
