"""Tests for the SARIF reporter."""

import json
import unittest

from pyshieldcheck.rules import Finding
from pyshieldcheck.reporter import to_sarif, to_json, validate_sarif


class TestSarif(unittest.TestCase):
    def _finding(self, rule_id="PSC-001"):
        return Finding(
            rule_id=rule_id,
            severity="error",
            message="test finding",
            location={"file": "test.py", "start_line": 1, "end_line": 1},
        )

    def test_valid_structure(self):
        sarif = to_sarif([self._finding()])
        errors = validate_sarif(sarif)
        self.assertEqual(errors, [])

    def test_empty_findings_valid(self):
        sarif = to_sarif([])
        errors = validate_sarif(sarif)
        self.assertEqual(errors, [])
        self.assertEqual(len(sarif["runs"][0]["results"]), 0)

    def test_version(self):
        sarif = to_sarif([])
        self.assertEqual(sarif["version"], "2.1.0")

    def test_tool_name(self):
        sarif = to_sarif([])
        name = sarif["runs"][0]["tool"]["driver"]["name"]
        self.assertEqual(name, "pyshieldcheck")

    def test_result_count_matches_findings(self):
        findings = [self._finding("PSC-001"), self._finding("PSC-002")]
        sarif = to_sarif(findings)
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)

    def test_unique_rules_collected(self):
        findings = [self._finding("PSC-001"), self._finding("PSC-001")]
        sarif = to_sarif(findings)
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 1)

    def test_to_json_parseable(self):
        sarif = to_sarif([self._finding()])
        j = to_json(sarif)
        parsed = json.loads(j)
        self.assertEqual(parsed["version"], "2.1.0")

    def test_validate_bad_sarif(self):
        errors = validate_sarif({"version": "1.0"})
        self.assertTrue(len(errors) > 0)

    def test_validate_missing_runs(self):
        errors = validate_sarif({"version": "2.1.0"})
        self.assertIn("Missing 'runs' array", errors)


if __name__ == "__main__":
    unittest.main()
