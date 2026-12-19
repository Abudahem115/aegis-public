"""Real bounded CLI runs on synthetic sources, never the benchmark corpus."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from local.cli.main import main
from local.project_code_preview.constants import PROJECT_CODE_PREVIEW_REPORT_SCHEMA
from local.project_code_preview.validate_project_code_preview_controller_report import (
    validate_project_code_preview_controller_report,
)


class ProjectCodePreviewCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def sources(
        self, terminal: str = "    exec(code)\n", guarded: bool = False
    ) -> None:
        entry = (
            "    if text == 'allowed':\n        relay(text)\n"
            if guarded
            else "    relay(text)\n"
        )
        for name, source in {
            "entry.py": "from pkg.relay import relay\ndef start():\n    text = input()\n"
            + entry,
            "pkg/relay.py": "from pkg.terminal import consume\ndef relay(value):\n    consume(value)\n",
            "pkg/terminal.py": "def consume(code):\n" + terminal,
        }.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source, encoding="utf-8")

    def scan(self, preview: bool = True) -> tuple[int, dict[str, Any]]:
        args = ["scan", str(self.root), "--format", "json", "--isolation", "process"]
        args.extend(("--rule-policy", "development"))
        if preview:
            args.append("--experimental-project-code")
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            status = main(args)
        report: dict[str, Any] = json.loads(output.getvalue())
        self.assertIn("coverage", report, (status, report, errors.getvalue()))
        if preview:
            validate_project_code_preview_controller_report(report)
        return status, report

    def test_cross_file_eval_exec_have_conditional_findings_not_just_path_sat(
        self,
    ) -> None:
        for sink in ("eval", "exec"):
            with self.subTest(sink=sink):
                self.sources(f"    {sink}(code)\n")
                status, report = self.scan()
                self.assertEqual(status, 1)
                self.assertEqual(
                    report["schema_version"], PROJECT_CODE_PREVIEW_REPORT_SCHEMA
                )
                evidence = report["experimental_project_code"]
                self.assertEqual(evidence["finding_count"], 1)
                self.assertEqual(evidence["record_count"], 1)
                record = evidence["records"][0]
                self.assertEqual(record["source"]["path"], "entry.py")
                self.assertEqual(record["sink"]["path"], "pkg/terminal.py")
                self.assertEqual(len(record["call_chain"]), 2)
                self.assertEqual(record["violation_evaluation"]["solver_result"], "sat")
                self.assertEqual(
                    record["violation_evaluation"]["constraint_kind"],
                    "candidate_rule_violation",
                )
                self.assertEqual(
                    record["path_evaluation"]["constraint_kind"],
                    "candidate_path_feasibility",
                )
                self.assertNotEqual(
                    record["path_evaluation"]["constraint_id"],
                    record["violation_evaluation"]["constraint_id"],
                )
                self.assertEqual(report["coverage"]["completeness"], "partial")
                self.assertIs(evidence["policy"]["development_only"], True)
                self.assertNotIn(str(self.root), json.dumps(evidence))
                self.assertNotIn("text", record["syntax_witness"])

    def test_default_report_stays_released_policy_only(self) -> None:
        self.sources()
        status, baseline = self.scan(False)
        self.assertEqual(status, 6)
        self.assertEqual(baseline["schema_version"], "aegis.cli.frontend-report.v5")
        self.assertNotIn("experimental_project_code", baseline)
        self.assertNotIn("selected_policy_coverage", baseline)
        _, preview = self.scan()
        self.assertEqual(baseline["coverage"], preview["selected_policy_coverage"])

    def test_contradiction_keeps_unsat_and_never_clears_project(self) -> None:
        self.sources("    if code != 'allowed':\n        exec(code)\n", guarded=True)
        status, report = self.scan()
        evidence = report["experimental_project_code"]
        self.assertEqual(status, 6)
        self.assertEqual(evidence["record_count"], 1)
        self.assertEqual(evidence["finding_count"], 0)
        self.assertEqual(
            evidence["records"][0]["violation_evaluation"]["solver_result"], "unsat"
        )
        self.assertEqual(report["coverage"]["security_verdict"], "inconclusive")

    def test_path_sat_with_literal_restriction_is_not_violation_sat(self) -> None:
        self.sources("    if code == '1 + 2':\n        exec(code)\n")
        status, report = self.scan()
        record = report["experimental_project_code"]["records"][0]
        self.assertEqual(status, 6)
        self.assertEqual(record["path_evaluation"]["solver_result"], "sat")
        self.assertEqual(record["violation_evaluation"]["solver_result"], "unknown")

    def test_empty_inventory_is_explicitly_partial_and_not_a_clear(self) -> None:
        (self.root / "app.py").write_text(
            "def constant():\n    return 1\n", encoding="utf-8"
        )
        status, report = self.scan()
        self.assertEqual(status, 6)
        evidence = report["experimental_project_code"]
        self.assertEqual(evidence["records"], [])
        self.assertEqual(evidence["findings"], [])
        self.assertEqual(evidence["completeness"], "partial")
        self.assertEqual(
            report["selected_policy_coverage"]["security_verdict"],
            "no_findings_detected",
        )

    def test_repeat_keeps_exact_diagnostic_evidence(self) -> None:
        self.sources()
        first = self.scan()[1]["experimental_project_code"]
        second = self.scan()[1]["experimental_project_code"]
        self.assertEqual(first, second)

    def test_mixed_decisions_survive_one_real_worker_roundtrip(self) -> None:
        self.sources("    if code != 'allowed':\n        exec(code)\n")
        (self.root / "entry.py").write_text(
            "from pkg.relay import relay\n"
            "def reachable():\n    text = input()\n    relay(text)\n"
            "def excluded():\n    text = input()\n"
            "    if text == 'allowed':\n        relay(text)\n"
            "def restricted():\n    text = input()\n"
            "    if text == '1 + 2':\n        relay(text)\n",
            encoding="utf-8",
        )
        status, report = self.scan()
        evidence = report["experimental_project_code"]
        self.assertEqual(status, 1)
        self.assertEqual(evidence["record_count"], 3)
        self.assertEqual(evidence["finding_count"], 1)
        self.assertEqual(
            {
                record["violation_evaluation"]["solver_result"]
                for record in evidence["records"]
            },
            {"sat", "unsat", "unknown"},
        )

    def test_module_source_forward_flow_remains_unknown(self) -> None:
        (self.root / "app.py").write_text(
            "def consume(code):\n    exec(code)\ncode = input()\nconsume(code)\n",
            encoding="utf-8",
        )
        status, report = self.scan()
        evidence = report["experimental_project_code"]
        self.assertEqual(status, 6)
        self.assertGreater(evidence["record_count"], 0)
        self.assertEqual(evidence["finding_count"], 0)
        self.assertTrue(
            all(
                record["violation_evaluation"]["solver_result"] == "unknown"
                for record in evidence["records"]
            )
        )

    def test_sources_are_not_imported_or_executed(self) -> None:
        self.sources()
        marker = self.root / "must-not-exist.txt"
        (self.root / "side_effect.py").write_text(
            f"open({str(marker)!r}, 'w').write('executed')\nraise RuntimeError('executed')\n",
            encoding="utf-8",
        )
        self.scan()
        self.assertFalse(marker.exists())

    def test_incompatible_modes_refuse_before_process_or_docker(self) -> None:
        base = [
            "scan",
            str(self.root),
            "--rule-policy",
            "development",
            "--experimental-project-code",
        ]
        for extra in (
            [],
            ["--format", "json", "--isolation", "container"],
            ["--format", "json", "--benchmark-evidence"],
            ["--format", "json", "--changed-only"],
        ):
            with (
                self.subTest(extra=extra),
                patch("local.cli.run_scan_command.run_isolated_frontend") as process,
                patch("local.cli.run_scan_command.run_docker_frontend") as docker,
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                self.assertNotEqual(main(base + extra), 0)
                process.assert_not_called()
                docker.assert_not_called()

    def test_preview_is_hidden_and_only_scan_accepts_it(self) -> None:
        for command in ([], ["scan"]):
            output = io.StringIO()
            with redirect_stdout(output):
                with self.assertRaises(SystemExit) as stopped:
                    main([*command, "--help"])
                self.assertEqual(stopped.exception.code, 0)
            self.assertNotIn("experimental-project-code", output.getvalue())
        for command in ("doctor", "inspect"):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as stopped:
                    main([command, "--experimental-project-code"])
                self.assertEqual(stopped.exception.code, 2)

    def test_preview_refuses_the_reviewed_policy_before_worker_start(self) -> None:
        self.sources()
        args = [
            "scan",
            str(self.root),
            "--format",
            "json",
            "--experimental-project-code",
        ]
        with (
            patch("local.cli.run_scan_command.run_isolated_frontend") as process,
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            self.assertNotEqual(main(args), 0)
        process.assert_not_called()


if __name__ == "__main__":
    unittest.main()
