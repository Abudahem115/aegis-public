"""M18D: CLI end-to-end verification closure.

M18B proved the SecurityVerdict/exit-code contracts as pure functions;
M18C wired PythonProjectVerifier into `aegis scan`. This file closes the
loop by driving every reachable verdict exclusively through the real CLI
entry point (`local.cli.main`) -- which spawns the actual sandboxed worker
subprocess via run_isolated_frontend, exactly as a real invocation would --
never by calling PythonProjectVerifier or derive_security_verdict directly.
`inspect` is proven to stay permanently capped below verification.
"""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

from local.cli.exit_code import ExitCode
from local.cli.exit_code_for_security_verdict import exit_code_for_security_verdict
from local.cli.main import main
from local.cli.security_verdict_from_dict import security_verdict_from_dict

FINDINGS_DETECTED_SOURCE = (
    "import os\ndef run():\n    command = input()\n    os.system(command)\n"
)
CWE94_EVAL_SOURCE = "def run():\n    code = input()\n    return eval(code)\n"
CWE94_EXEC_SOURCE = "def run():\n    code = input()\n    exec(code)\n"
INCONCLUSIVE_SOURCE = (
    "import subprocess\n"
    "def f(x):\n"
    "    f(x)\n"
    "    subprocess.run('literal', shell=False)\n\n"
    "f(input())\n"
)
NO_FINDINGS_SOURCE = "def run():\n    print('no sinks here')\n"
VER83_SOURCE = (
    "import subprocess\n\n"
    "def entry_fn(x):\n"
    "    subprocess.run(x, shell=True)\n\n"
    "val = input()\n"
    "entry_fn(val)\n"
)
VER83_AMBIGUOUS_SOURCE = (
    "import subprocess\n\n"
    "def entry_fn(x):\n"
    "    subprocess.run(x, shell=True)\n\n"
    "if condition:\n"
    "    val = input()\n"
    "else:\n"
    "    val = 'safe'\n"
    "entry_fn(val)\n"
)


class InteractiveStringIO(io.StringIO):
    def isatty(self) -> bool:
        return True


def _scan_json(source: str) -> tuple[int, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as directory:
        Path(directory, "app.py").write_bytes(source.encode("utf-8"))
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            exit_code = main(["scan", directory, "--format", "json"])
        report: dict[str, Any] = json.loads(stdout.getvalue())
    return exit_code, report


class CLIVerificationClosureTests(unittest.TestCase):
    def test_findings_detected_end_to_end(self) -> None:
        exit_code, report = _scan_json(FINDINGS_DETECTED_SOURCE)

        self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
        self.assertEqual(report["schema_version"], "aegis.cli.frontend-report.v5")
        self.assertEqual(report["coverage"]["completed_through"], "verification")
        self.assertEqual(report["coverage"]["security_verdict"], "findings_detected")
        self.assertGreater(report["coverage"]["finding_count"], 0)
        family = report["coverage"]["family_coverage"]
        self.assertEqual(
            family["profile_id"],
            "aegis.python.3.12.top10-ai-families.family-coverage",
        )
        self.assertEqual(family["profile_version"], "2.8.0")
        self.assertEqual(family["module_results"], 1)
        self.assertEqual(family["gap_groups"], 0)
        self.assertEqual(len(family["project_verification_result_id"]), 64)

    def test_cwe94_eval_and_exec_are_detected_end_to_end(self) -> None:
        for source in (CWE94_EVAL_SOURCE, CWE94_EXEC_SOURCE):
            with self.subTest(source=source):
                exit_code, report = _scan_json(source)

                self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
                self.assertEqual(
                    report["coverage"]["security_verdict"],
                    "findings_detected",
                )
                self.assertGreater(report["coverage"]["finding_count"], 0)

    def test_ver83_module_assignment_finding_is_detected_end_to_end(self) -> None:
        exit_code, report = _scan_json(VER83_SOURCE)

        self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
        self.assertEqual(report["coverage"]["completed_through"], "verification")
        self.assertEqual(report["coverage"]["security_verdict"], "findings_detected")
        self.assertEqual(report["coverage"]["completeness"], "partial")
        self.assertGreater(report["coverage"]["limitation_count"], 0)
        self.assertGreater(report["coverage"]["finding_count"], 0)

    def test_ver83_ambiguous_module_assignment_is_inconclusive_end_to_end(self) -> None:
        exit_code, report = _scan_json(VER83_AMBIGUOUS_SOURCE)

        self.assertEqual(exit_code, ExitCode.VERIFICATION_INCONCLUSIVE)
        self.assertEqual(report["coverage"]["security_verdict"], "inconclusive")
        self.assertEqual(report["coverage"]["completeness"], "partial")
        self.assertEqual(report["coverage"]["finding_count"], 0)
        self.assertGreater(report["coverage"]["limitation_count"], 0)

    def test_inconclusive_end_to_end(self) -> None:
        exit_code, report = _scan_json(INCONCLUSIVE_SOURCE)

        self.assertEqual(exit_code, ExitCode.VERIFICATION_INCONCLUSIVE)
        self.assertEqual(report["coverage"]["security_verdict"], "inconclusive")
        self.assertEqual(report["coverage"]["completeness"], "partial")
        self.assertEqual(report["coverage"]["finding_count"], 0)

    def test_no_findings_detected_end_to_end(self) -> None:
        exit_code, report = _scan_json(NO_FINDINGS_SOURCE)

        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertEqual(report["coverage"]["security_verdict"], "no_findings_detected")
        self.assertEqual(report["coverage"]["completeness"], "complete")
        self.assertEqual(report["coverage"]["finding_count"], 0)

    def test_exit_code_always_matches_the_policy_function_for_every_verdict(
        self,
    ) -> None:
        for source in (
            FINDINGS_DETECTED_SOURCE,
            INCONCLUSIVE_SOURCE,
            NO_FINDINGS_SOURCE,
        ):
            exit_code, report = _scan_json(source)
            verdict = security_verdict_from_dict(report["coverage"])

            self.assertEqual(
                exit_code,
                int(exit_code_for_security_verdict(verdict)),
                f"CLI exit code drifted from the exit-code policy for {source!r}",
            )

    def test_real_finding_scans_are_deterministic_across_two_full_runs(self) -> None:
        for source in (
            FINDINGS_DETECTED_SOURCE,
            CWE94_EVAL_SOURCE,
            CWE94_EXEC_SOURCE,
            VER83_SOURCE,
        ):
            with tempfile.TemporaryDirectory() as directory:
                Path(directory, "app.py").write_bytes(source.encode("utf-8"))
                outputs: list[str] = []
                for _ in range(2):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        exit_code = main(["scan", directory, "--format", "json"])
                    self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
                    outputs.append(stdout.getvalue())

            # parse_cache hit/miss counts legitimately differ between the
            # cold first run and the warm second run; everything else --
            # the actual security-relevant content -- must still match.
            reports = [json.loads(output) for output in outputs]
            for report_dict in reports:
                for stage in report_dict["stages"]:
                    if stage["name"] == "parsers":
                        del stage["metrics"]["parse_cache"]
            self.assertEqual(reports[0], reports[1])

    def test_inspect_never_reaches_verification_even_at_its_max_stage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_bytes(
                FINDINGS_DETECTED_SOURCE.encode("utf-8")
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(
                    [
                        "inspect",
                        directory,
                        "--stage",
                        "linking",
                        "--format",
                        "json",
                    ]
                )
            report = json.loads(stdout.getvalue())

        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertEqual(report["schema_version"], "aegis.cli.frontend-report.v2")
        self.assertEqual(report["coverage"]["completed_through"], "linking")
        self.assertEqual(report["coverage"]["security_verdict"], "not_available")

    def test_text_format_renders_the_real_findings_detected_label(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_bytes(
                FINDINGS_DETECTED_SOURCE.encode("utf-8")
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(["--color", "never", "scan", directory])
            rendered = stdout.getvalue()

        self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
        self.assertIn("[FINDINGS DETECTED]", rendered)
        self.assertNotIn("[NOT AVAILABLE]", rendered)

    def test_interactive_timer_reaches_the_verification_phase(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_bytes(NO_FINDINGS_SOURCE.encode("utf-8"))
            stdout = InteractiveStringIO()
            progress = InteractiveStringIO()
            with redirect_stdout(stdout), redirect_stderr(progress):
                exit_code = main(["--color", "never", "scan", directory])

        self.assertEqual(exit_code, ExitCode.SUCCESS)
        for phase in ("DISCOVERY", "VALIDATION", "PARSERS", "LINKING", "VERIFICATION"):
            self.assertRegex(
                stdout.getvalue(),
                rf"{phase}\s+\[PASS\]\s+.*\s\d{{2}}:\d{{2}}\.\d{{3}}\n",
            )


if __name__ == "__main__":
    unittest.main()
