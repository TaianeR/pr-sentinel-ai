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


def test_does_not_detect_os_system_when_alias_is_shadowed_by_parameter():
    analyzer = PythonAnalyzer()

    source = """
import os as sistema

def executar(sistema):
    sistema.system("comando")
"""

    findings = analyzer.analyze(source, "example.py")

    assert not any(item["rule_id"] == "PY004" for item in findings)


def test_function_import_does_not_override_module_alias():
    analyzer = PythonAnalyzer()

    source = """
import os as lib

def helper():
    import pickle as lib
    lib.loads(data)

lib.system("comando")
"""

    findings = analyzer.analyze(source, "example.py")

    assert any(item["rule_id"] == "PY004" for item in findings)


def test_detects_os_system_imported_inside_function():
    analyzer = PythonAnalyzer()

    source = """
def executar():
    import os as sistema
    sistema.system("comando")
"""

    findings = analyzer.analyze(source, "example.py")

    assert any(item["rule_id"] == "PY004" for item in findings)


def test_does_not_detect_os_system_when_alias_is_shadowed_by_assignment():
    analyzer = PythonAnalyzer()

    source = """
import os as sistema

def executar():
    sistema = obter_objeto()
    sistema.system("comando")
"""

    findings = analyzer.analyze(source, "example.py")

    assert not any(item["rule_id"] == "PY004" for item in findings)


def test_does_not_detect_os_system_after_global_alias_reassignment():
    analyzer = PythonAnalyzer()

    source = """
import os as sistema

def executar():
    global sistema
    sistema = obter_objeto()
    sistema.system("comando")
"""

    findings = analyzer.analyze(source, "example.py")

    assert not any(item["rule_id"] == "PY004" for item in findings)


def test_does_not_detect_os_system_after_nonlocal_alias_reassignment():
    analyzer = PythonAnalyzer()

    source = """
def externa():
    import os as sistema

    def interna():
        nonlocal sistema
        sistema = obter_objeto()
        sistema.system("comando")
"""

    findings = analyzer.analyze(source, "example.py")

    assert not any(item["rule_id"] == "PY004" for item in findings)


def test_comprehension_target_does_not_shadow_outer_import():
    analyzer = PythonAnalyzer()

    source = """
import os as sistema

def executar(objetos):
    [sistema for sistema in objetos]
    sistema.system("comando")
"""

    findings = analyzer.analyze(source, "example.py")

    assert any(item["rule_id"] == "PY004" for item in findings)


def test_conditional_imports_do_not_depend_on_branch_order():
    analyzer = PythonAnalyzer()

    source = """
if condition:
    import pickle as lib
else:
    import os as lib

lib.system("comando")
"""

    findings = analyzer.analyze(source, "example.py")

    assert not any(item["rule_id"] == "PY004" for item in findings)


def test_does_not_detect_os_system_when_lambda_parameter_shadows_alias():
    analyzer = PythonAnalyzer()
    source = """
import os as sistema
executar = lambda sistema: sistema.system("comando")
"""
    findings = analyzer.analyze(source)

    assert not any(item["rule_id"] == "PY004" for item in findings)


def test_detects_os_system_inside_lambda_without_shadowing_alias():
    analyzer = PythonAnalyzer()
    source = """
import os as sistema
executar = lambda: sistema.system("comando")
"""
    findings = analyzer.analyze(source)

    assert any(item["rule_id"] == "PY004" for item in findings)


def test_does_not_detect_os_system_when_comprehension_target_shadows_alias():
    analyzer = PythonAnalyzer()
    source = """
import os as sistema
resultado = [sistema.system("comando") for sistema in objetos]
"""
    findings = analyzer.analyze(source)

    assert not any(item["rule_id"] == "PY004" for item in findings)


def test_detects_os_system_inside_comprehension_without_shadowing_alias():
    analyzer = PythonAnalyzer()
    source = """
import os as sistema
resultado = [sistema.system("comando") for item in objetos]
"""
    findings = analyzer.analyze(source)

    assert any(item["rule_id"] == "PY004" for item in findings)


def test_nested_class_does_not_inherit_outer_class_import_alias():
    analyzer = PythonAnalyzer()

    source = """
class Externa:
    import os as sistema

    class Interna:
        sistema.system("comando")
"""

    findings = analyzer.analyze(source, "example.py")

    assert not any(item["rule_id"] == "PY004" for item in findings)


def test_nested_class_method_does_not_inherit_outer_class_import_alias():
    analyzer = PythonAnalyzer()

    source = """
class Externa:
    import os as sistema

    class Interna:
        def executar(self):
            sistema.system("comando")
"""

    findings = analyzer.analyze(source, "example.py")

    assert not any(item["rule_id"] == "PY004" for item in findings)


def test_module_import_alias_remains_visible_inside_nested_class_method():
    analyzer = PythonAnalyzer()

    source = """
import os as sistema

class Externa:
    class Interna:
        def executar(self):
            sistema.system("comando")
"""

    findings = analyzer.analyze(source, "example.py")

    assert any(item["rule_id"] == "PY004" for item in findings)
