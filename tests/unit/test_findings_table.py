"""The findings table: one line per finding, then where each value came from."""

import hashlib
import re
import tempfile
import unittest
from pathlib import Path
from typing import Any

from local.cli.cwe_display_name import cwe_display_name
from local.cli.render_findings_table import render_findings_table
from local.cli.render_text_report import render_text_report
from local.cli.repair_strategy_cwe_ids import REPAIR_STRATEGY_CWE_IDS


def _row(cwe_id: str, path: str, line: int, outcome: str = "not_present") -> dict[str, Any]:
    return {
        "pipeline": "intraprocedural",
        "rule_id": f"AEGIS.PYTHON.{cwe_id}.RULE",
        "rule_version": "1.0.0",
        "cwe_id": cwe_id,
        "message": "",
        "source": {"path": path, "target_path": ["input"], "line": 2, "column": 5},
        "sink": {
            "path": path,
            "target_path": ["os", "system"],
            "line": line,
            "column": 5,
            "argument_index": 0,
        },
        "neutralization_outcome": outcome,
        "limitations": [],
    }


class FindingsTableTests(unittest.TestCase):
    def test_each_finding_gets_a_numbered_row_and_a_flow_line(self) -> None:
        lines = render_findings_table(
            [_row("CWE-89", "users.py", 12), _row("CWE-94", "pkg/tools.py", 7)],
            False,
        )
        text = "\n".join(lines)

        self.assertRegex(lines[0], r"#  PATH +LINE +CWE +VULNERABILITY")
        self.assertRegex(text, r"1  users\.py +12 +CWE-89 +SQL injection")
        self.assertRegex(text, r"2  pkg/tools\.py +7 +CWE-94 +Code injection")
        self.assertIn("FLOW  input -> os.system", text)
        self.assertIn("FROM  from users.py:2:5   AEGIS.PYTHON.CWE-89.RULE", text)

    def test_a_caller_that_knows_the_proposals_overrides_the_family(self) -> None:
        text = "\n".join(
            render_findings_table([_row("CWE-78", "app.py", 4)], False, [False])
        )

        self.assertRegex(text, r"1  app\.py +4 +CWE-78 +OS command injection +no")
        self.assertIn("REPAIR", text)

    def test_code_line_requires_the_analyzed_snapshot_hash(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "app.py"
            path.write_text("source = input()\nreturn source\n", encoding="utf-8")
            row = _row("CWE-79", "app.py", 2)
            row["sink"]["snapshot_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()

            text = "\n".join(render_findings_table([row], False, project_root=root))
            self.assertIn("CODE  return source", text)

            path.write_text("source = input()\nreturn escaped\n", encoding="utf-8")
            changed = "\n".join(render_findings_table([row], False, project_root=root))
            self.assertNotIn("CODE  return escaped", changed)
            self.assertNotIn("CODE  return source", changed)

    def test_code_line_is_terminal_safe_and_stays_inside_project(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            project = Path(root) / "project"
            project.mkdir()
            outside = Path(root) / "outside.py"
            outside.write_text("return secret\n", encoding="utf-8")
            row = _row("CWE-79", "../outside.py", 1)
            row["sink"]["snapshot_sha256"] = hashlib.sha256(outside.read_bytes()).hexdigest()
            self.assertNotIn(
                "CODE", "\n".join(render_findings_table([row], False, project_root=str(project)))
            )

            inside = project / "app.py"
            inside.write_text("return value # \x1b[2J\n", encoding="utf-8")
            row["sink"]["path"] = "app.py"
            row["sink"]["snapshot_sha256"] = hashlib.sha256(inside.read_bytes()).hexdigest()
            rendered = "\n".join(
                render_findings_table([row], False, project_root=str(project))
            )
            self.assertIn(r"CODE  return value # \x1b[2J", rendered)
            self.assertNotIn("\x1b", rendered)

    def test_a_neutralization_that_is_not_absent_is_shown(self) -> None:
        text = "\n".join(
            render_findings_table([_row("CWE-78", "app.py", 4, "unknown")], False)
        )

        self.assertIn("neutralization: unknown", text)

    def test_every_family_with_rules_has_a_name(self) -> None:
        for cwe_id in (
            "CWE-22",
            "CWE-78",
            "CWE-79",
            "CWE-89",
            "CWE-94",
            "CWE-125",
            "CWE-259",
            "CWE-330",
            "CWE-427",
            "CWE-457",
            "CWE-772",
        ):
            with self.subTest(cwe_id=cwe_id):
                self.assertTrue(cwe_display_name(cwe_id))
        self.assertEqual(cwe_display_name("CWE-1"), "")

    def test_the_repair_families_match_the_patcher_strategy_modules(self) -> None:
        strategies = Path(__file__).resolve().parents[2] / (
            "core_engine/patchers/languages/python"
        )
        families = {
            f"CWE-{match.group(1)}"
            for path in strategies.glob("python_cwe*.py")
            if (match := re.match(r"python_cwe(\d+)_", path.name))
        }

        self.assertEqual(REPAIR_STRATEGY_CWE_IDS, families)

    def test_the_scan_report_prints_the_table_with_a_count(self) -> None:
        report: dict[str, Any] = {
            "project": {"root": "/p", "language": "python"},
            "coverage": {
                "completed_through": "verification",
                "completeness": "complete",
                "finding_count": 1,
                "reason": "One finding.",
                "rule_policy": "development",
                "security_verdict": "findings_detected",
            },
            "stages": [],
            "parser_provenance": None,
            "details": {"files": [], "modules": [], "edges": []},
            "warnings": [],
            "findings": [_row("CWE-772", "config.py", 5)],
        }

        text = render_text_report(report)

        self.assertRegex(text, r"VERDICT +\[FINDINGS DETECTED\]")
        self.assertRegex(text, r"VERIFICATION +\[PASS\] +1 finding, completeness complete")
        self.assertIn("not the reviewed product policy", text)
        self.assertIn("FINDINGS  1 found", text)
        self.assertRegex(text, r"1  config\.py +5 +CWE-772 +Resource not released")

    def test_scan_hides_environment_but_inspect_keeps_it(self) -> None:
        report: dict[str, Any] = {
            "command": "scan",
            "project": {"root": "/p", "language": "python"},
            "coverage": {
                "completed_through": "verification",
                "security_verdict": "inconclusive",
                "reason": "Partial coverage.",
            },
            "stages": [],
            "details": {"files": [], "modules": [], "edges": []},
            "warnings": [],
            "parser_provenance": None,
            "execution_environment": {
                "isolation": "worker_process",
                "resource_limit_backend": "windows_job_object",
                "memory_limit_bytes": 1 << 30,
                "wall_timeout_seconds": 60,
                "cpu_limit_seconds": 60,
            },
        }
        self.assertNotIn("ENVIRONMENT", render_text_report(report))
        report["command"] = "inspect"
        self.assertIn("ENVIRONMENT", render_text_report(report))


if __name__ == "__main__":
    unittest.main()
