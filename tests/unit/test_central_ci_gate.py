"""The CI gate fails closed on everything but a complete, current, finding-free report."""

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from central.ci_gate import main

HEAD = "c" * 40


def _write(directory: str, payload: Any) -> str:
    path = Path(directory) / "report.json"
    path.write_text(payload if isinstance(payload, str) else json.dumps(payload), encoding="utf-8")
    return str(path)


def _report(verdict: str, findings: int, completeness: str = "complete") -> dict[str, Any]:
    return {
        "schema_version": "aegis.cli-report/4.0.0",
        "coverage": {
            "security_verdict": verdict,
            "finding_count": findings,
            "completeness": completeness,
            "execution_status": "complete",
        },
    }


class CiGateTests(unittest.TestCase):
    def test_exit_codes(self) -> None:
        for label, payload, expected in (
            ("clean", _report("no_findings_detected", 0), 0),
            ("findings", _report("findings_detected", 2), 1),
            ("inconclusive", _report("inconclusive", 0), 1),
            ("not available", _report("not_available", 0), 1),
            ("partial", _report("no_findings_detected", 0, "partial"), 1),
            ("not json", "{", 1),
            ("not an object", "[]", 1),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                self.assertEqual(expected, main([_write(directory, payload), "--head-sha", HEAD]))

    def test_a_missing_report_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(1, main([str(Path(directory) / "absent.json"), "--head-sha", HEAD]))


if __name__ == "__main__":
    unittest.main()
