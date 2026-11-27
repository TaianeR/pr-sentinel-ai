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
