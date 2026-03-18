"""Tests for the scan analyzer."""

import unittest

from pyshieldcheck.parser import parse_source
from pyshieldcheck.analyzer import scan
from pyshieldcheck.rules import list_rule_ids


class TestScan(unittest.TestCase):
    def test_clean_code_no_findings(self):
        root = parse_source("x = 1\nprint(x)")
        findings = scan(root)
        self.assertEqual(len(findings), 0)

    def test_multiple_rules_fire(self):
        code = 'password = "real_secret"\neval(password)'
        root = parse_source(code)
        findings = scan(root)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("PSC-001", rule_ids)
        self.assertIn("PSC-002", rule_ids)

    def test_rule_filtering(self):
        code = 'password = "real_secret"\neval(password)'
        root = parse_source(code)
        findings = scan(root, rule_ids=["PSC-001"])
        self.assertTrue(all(f.rule_id == "PSC-001" for f in findings))

    def test_findings_sorted_by_line(self):
        code = 'eval("a")\nexec("b")'
        root = parse_source(code)
        findings = scan(root)
        lines = [f.location.get("start_line", 0) for f in findings]
        self.assertEqual(lines, sorted(lines))

    def test_all_four_rules_registered(self):
        ids = list_rule_ids()
        self.assertIn("PSC-001", ids)
        self.assertIn("PSC-002", ids)
        self.assertIn("PSC-003", ids)
        self.assertIn("PSC-004", ids)
        self.assertEqual(len(ids), 4)

    def test_empty_rule_filter_returns_nothing(self):
        code = 'eval("x")'
        root = parse_source(code)
        findings = scan(root, rule_ids=["NONEXISTENT"])
        self.assertEqual(len(findings), 0)


if __name__ == "__main__":
    unittest.main()
