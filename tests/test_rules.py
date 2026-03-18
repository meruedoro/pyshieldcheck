"""Tests for individual detection rules."""

import unittest

from pyshieldcheck.parser import parse_source
from pyshieldcheck.rules.hardcoded_secrets import detect_hardcoded_secrets
from pyshieldcheck.rules.dangerous_calls import detect_dangerous_calls
from pyshieldcheck.rules.bare_except import detect_bare_except
from pyshieldcheck.rules.shell_injection import detect_shell_injection


class TestHardcodedSecrets(unittest.TestCase):
    def test_password_string_flagged(self):
        root = parse_source('password = "supersecret123"')
        findings = detect_hardcoded_secrets(root)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "PSC-001")
        self.assertEqual(findings[0].severity, "error")

    def test_api_key_flagged(self):
        root = parse_source('API_KEY = "sk-abc123def456"')
        findings = detect_hardcoded_secrets(root)
        self.assertEqual(len(findings), 1)

    def test_token_flagged(self):
        root = parse_source('auth_token = "bearer_xyz789"')
        findings = detect_hardcoded_secrets(root)
        self.assertEqual(len(findings), 1)

    def test_normal_variable_clean(self):
        root = parse_source('name = "Alice"')
        findings = detect_hardcoded_secrets(root)
        self.assertEqual(len(findings), 0)

    def test_placeholder_ignored(self):
        root = parse_source('password = "changeme"')
        findings = detect_hardcoded_secrets(root)
        self.assertEqual(len(findings), 0)

    def test_empty_string_ignored(self):
        root = parse_source('password = ""')
        findings = detect_hardcoded_secrets(root)
        self.assertEqual(len(findings), 0)

    def test_integer_value_ignored(self):
        root = parse_source("password = 12345")
        findings = detect_hardcoded_secrets(root)
        self.assertEqual(len(findings), 0)

    def test_dummy_ignored(self):
        root = parse_source('secret = "dummy"')
        findings = detect_hardcoded_secrets(root)
        self.assertEqual(len(findings), 0)


class TestDangerousCalls(unittest.TestCase):
    def test_eval_flagged(self):
        root = parse_source('eval("1+1")')
        findings = detect_dangerous_calls(root)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "PSC-002")

    def test_exec_flagged(self):
        root = parse_source('exec("print(1)")')
        findings = detect_dangerous_calls(root)
        self.assertEqual(len(findings), 1)

    def test_safe_call_clean(self):
        root = parse_source('print("hello")')
        findings = detect_dangerous_calls(root)
        self.assertEqual(len(findings), 0)

    def test_method_call_clean(self):
        root = parse_source('obj.eval()')
        findings = detect_dangerous_calls(root)
        # obj.eval() is an attribute call, not a direct name call
        self.assertEqual(len(findings), 0)


class TestBareExcept(unittest.TestCase):
    def test_bare_except_flagged(self):
        root = parse_source("try:\n    x = 1\nexcept:\n    pass")
        findings = detect_bare_except(root)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "PSC-003")
        self.assertEqual(findings[0].severity, "warning")

    def test_typed_except_clean(self):
        root = parse_source("try:\n    x = 1\nexcept ValueError:\n    pass")
        findings = detect_bare_except(root)
        self.assertEqual(len(findings), 0)

    def test_multiple_except_one_bare(self):
        code = (
            "try:\n"
            "    x = 1\n"
            "except ValueError:\n"
            "    pass\n"
            "except:\n"
            "    pass\n"
        )
        root = parse_source(code)
        findings = detect_bare_except(root)
        self.assertEqual(len(findings), 1)


class TestShellInjection(unittest.TestCase):
    def test_subprocess_run_shell_true(self):
        code = "import subprocess\nsubprocess.run('ls', shell=True)"
        root = parse_source(code)
        findings = detect_shell_injection(root)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "PSC-004")

    def test_subprocess_call_shell_true(self):
        code = "import subprocess\nsubprocess.call('ls', shell=True)"
        root = parse_source(code)
        findings = detect_shell_injection(root)
        self.assertEqual(len(findings), 1)

    def test_subprocess_no_shell_clean(self):
        code = "import subprocess\nsubprocess.run(['ls'])"
        root = parse_source(code)
        findings = detect_shell_injection(root)
        self.assertEqual(len(findings), 0)

    def test_subprocess_shell_false_clean(self):
        code = "import subprocess\nsubprocess.run('ls', shell=False)"
        root = parse_source(code)
        findings = detect_shell_injection(root)
        self.assertEqual(len(findings), 0)


if __name__ == "__main__":
    unittest.main()
