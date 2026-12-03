from app.analyzers.python_analyzer import PythonAnalyzer


def test_detects_eval():
    analyzer = PythonAnalyzer()
    findings = analyzer.analyze("result = eval(user_input)", "example.py")
    assert any(item["rule_id"] == "PY002" for item in findings)


def test_detects_exec():
    analyzer = PythonAnalyzer()
    findings = analyzer.analyze("exec(user_input)", "example.py")
    assert any(item["rule_id"] == "PY003" for item in findings)


def test_detects_os_system():
    analyzer = PythonAnalyzer()
    findings = analyzer.analyze("import os\nos.system('ls')", "example.py")
    assert any(item["rule_id"] == "PY004" for item in findings)


def test_detects_pickle():
    analyzer = PythonAnalyzer()
    findings = analyzer.analyze("pickle.loads(data)", "example.py")
    assert any(item["rule_id"] == "PY005" for item in findings)


def test_detects_hardcoded_secret():
    analyzer = PythonAnalyzer()
    findings = analyzer.analyze("api_key = '123456789abcdef'", "example.py")
    assert any(item["rule_id"] == "PY006" for item in findings)


def test_safe_code_has_no_findings():
    analyzer = PythonAnalyzer()
    findings = analyzer.analyze("def add(a, b):\n    return a + b", "example.py")
    assert findings == []


def test_secret_evidence_redacts_sensitive_value():
    analyzer = PythonAnalyzer()

    secret = "123456789abcdef"
    findings = analyzer.analyze(f"api_key = '{secret}'", "example.py")

    finding = next(item for item in findings if item["rule_id"] == "PY006")

    assert finding["line"] == 1
    assert "code_snippet" in finding
    assert secret not in finding["code_snippet"]
    assert "<redacted>" in finding["code_snippet"]


def test_detects_subprocess_shell_true():
    analyzer = PythonAnalyzer()

    findings = analyzer.analyze(
        "import subprocess\nsubprocess.run('echo hello', shell=True)", "example.py"
    )

    finding = next(item for item in findings if item["rule_id"] == "PY007")

    assert finding["severity"] == "high"
    assert finding["line"] == 2
    assert "code_snippet" in finding


def test_subprocess_shell_false_has_no_finding():
    analyzer = PythonAnalyzer()

    findings = analyzer.analyze(
        "import subprocess\nsubprocess.run(['echo', 'hello'], shell=False)",
        "example.py",
    )

    assert not any(item["rule_id"] == "PY007" for item in findings)


def test_eval_finding_redacts_string_literals():
    analyzer = PythonAnalyzer()

    findings = analyzer.analyze(
        'result = eval("SENSITIVE_VALUE_123")',
        "example.py",
    )

    finding = next(item for item in findings if item["rule_id"] == "PY002")

    assert "SENSITIVE_VALUE_123" not in finding["code_snippet"]
    assert "<redacted>" in finding["code_snippet"]


def test_secret_inside_multiline_string_is_ignored():
    analyzer = PythonAnalyzer()

    source_code = '''message = """
password = "SUPER_SECRET_VALUE_123"
"""'''

    findings = analyzer.analyze(source_code, "example.py")

    assert not any(item["rule_id"] == "PY006" for item in findings)


def test_sanitization_failure_does_not_return_original_code():
    from unittest.mock import patch

    analyzer = PythonAnalyzer()

    original = "password = 'SUPER_SECRET_VALUE_123'"

    with patch(
        "app.analyzers.python_analyzer.tokenize.generate_tokens",
        side_effect=RuntimeError("Simulated tokenization failure"),
    ):
        result = analyzer._safe_snippet(original, 1)

    assert "SUPER_SECRET_VALUE_123" not in result
    assert result == "[snippet omitted for safety]"


def test_detects_eval_imported_with_alias():
    analyzer = PythonAnalyzer()
    source = "from builtins import eval as execute\nexecute('1 + 1')"

    findings = analyzer.analyze(source, "example.py")

    assert any(item["rule_id"] == "PY002" for item in findings)


def test_detects_os_system_imported_with_alias():
    analyzer = PythonAnalyzer()
    source = "import os as operating\noperating.system('ls')"

    findings = analyzer.analyze(source, "example.py")

    assert any(item["rule_id"] == "PY004" for item in findings)


def test_detects_pickle_imported_with_alias():
    analyzer = PythonAnalyzer()
    source = "from pickle import loads as decode\ndecode(data)"

    findings = analyzer.analyze(source, "example.py")

    assert any(item["rule_id"] == "PY005" for item in findings)


def test_detects_subprocess_imported_with_alias():
    analyzer = PythonAnalyzer()
    source = "import subprocess as sp\nsp.run('echo test', shell=True)"

    findings = analyzer.analyze(source, "example.py")

    assert any(item["rule_id"] == "PY007" for item in findings)


def test_does_not_detect_secret_in_comment():
    analyzer = PythonAnalyzer()
    source = "# api_key = '123456789abcdef'"

    findings = analyzer.analyze(source, "example.py")

    assert not any(item["rule_id"] == "PY006" for item in findings)


def test_does_not_detect_secret_inside_multiline_string():
    analyzer = PythonAnalyzer()
    source = 'message = """\npassword = "123456789abcdef"\n"""\n'

    findings = analyzer.analyze(source, "example.py")

    assert not any(item["rule_id"] == "PY006" for item in findings)


def test_safe_snippet_preserves_line_after_multiline_string():
    analyzer = PythonAnalyzer()

    source = 'message = """\nline 2\nline 3\n"""\nresult = eval(user_input)'

    findings = analyzer.analyze(source, "example.py")
    finding = next(item for item in findings if item["rule_id"] == "PY002")

    assert finding["line"] == 5
    assert finding["code_snippet"] != "[snippet unavailable]"
    assert "eval" in finding["code_snippet"]
