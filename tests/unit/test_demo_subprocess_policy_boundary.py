"""Keep the subprocess demonstration's policy boundary explicit.

The 35 repair demonstrations are run with the opt-in development policy.
This fixture must not be presented as a reviewed-policy repair success merely
because the development policy can find it.
"""

import json
import subprocess
import sys
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "docs" / "demo" / "repair-variants" / "cwe78" / "02-subprocess-shell"


def scan(*options: str) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-m", "local.cli", "scan", str(DEMO), *options, "--format", "json"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return completed.returncode, json.loads(completed.stdout)


class DemoSubprocessPolicyBoundaryTests(unittest.TestCase):
    def test_development_policy_detects_the_documented_fixture(self) -> None:
        code, report = scan("--rule-policy", "development")
        self.assertEqual(code, 1)
        self.assertEqual(report["coverage"]["rule_policy"], "development")
        self.assertTrue(
            any(finding["rule_id"] == "AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL" for finding in report["findings"])
        )

    def test_reviewed_policy_never_calls_an_absent_finding_safe(self) -> None:
        code, report = scan()
        self.assertIn(code, (1, 6))
        self.assertEqual(report["coverage"]["rule_policy"], "reviewed")
        if not report["findings"]:
            self.assertEqual(report["coverage"]["security_verdict"], "inconclusive")
            self.assertEqual(report["coverage"]["completeness"], "partial")


if __name__ == "__main__":
    unittest.main()
