from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from core_engine.exceptions import PathTraversalError
from local.cli.exit_code import ExitCode
from local.cli.main import main
from local.cli.render_cli_banner import render_cli_banner
from local.cli.render_cli_error import render_cli_error
from local.cli.render_text_report import render_text_report


class InteractiveStringIO(io.StringIO):
    def isatty(self) -> bool:
        return True


_GIT_EXECUTABLE = "git"


def _init_test_git_repo(directory: str) -> None:
    for args in (
        ["init", "--quiet"],
        ["config", "user.email", "aegis-test@example.invalid"],
        ["config", "user.name", "AEGis Test"],
    ):
        subprocess.run([_GIT_EXECUTABLE, *args], cwd=directory, check=True)


def _git_commit_all(directory: str, message: str) -> None:
    subprocess.run([_GIT_EXECUTABLE, "add", "."], cwd=directory, check=True)
    subprocess.run(
        [_GIT_EXECUTABLE, "commit", "--quiet", "-m", message],
        cwd=directory,
        check=True,
    )


class LocalCLITests(unittest.TestCase):
    def test_text_renderers_escape_untrusted_terminal_controls(self) -> None:
        stderr = io.StringIO()
        error = PathTraversalError(
            "Rejected\npath.",
            "Path: " + chr(27) + "[2J" + chr(0x202E) + "malicious.py",
        )
        with redirect_stderr(stderr):
            render_cli_error(
                error,
                ExitCode.VALIDATION_ERROR,
                "text",
                use_color=False,
            )

        rendered_error = stderr.getvalue()
        self.assertNotIn(chr(27), rendered_error)
        self.assertNotIn(chr(0x202E), rendered_error)
        self.assertIn(r"Rejected\npath.", rendered_error)
        self.assertIn(r"\x1b[2J\u202emalicious.py", rendered_error)

        report: dict[str, Any] = {
            "project": {
                "root": "project" + chr(27) + "[2J",
                "language": "python",
            },
            "coverage": {
                "completed_through": "validation",
                "security_verdict": "not_available",
                "reason": "not implemented",
            },
            "stages": [
                {
                    "name": "discovery",
                    "status": "passed",
                    "metrics": {"source_files": 0},
                },
                {
                    "name": "validation",
                    "status": "passed",
                    "metrics": {
                        "snapshots": 0,
                        "source_bytes": 0,
                        "warnings": 0,
                    },
                },
            ],
            "parser_provenance": None,
            "details": {
                "limit": 0,
                "files": [],
                "files_truncated": False,
                "modules": [],
                "modules_truncated": False,
                "edges": [],
                "edges_truncated": False,
            },
            "warnings": ["warning\nline"],
        }
        rendered_report = render_text_report(report)
        self.assertNotIn(chr(27), rendered_report)
        self.assertIn(r"project\x1b[2J", rendered_report)
        self.assertIn(r"warning\nline", rendered_report)

    def test_invalid_public_command_does_not_disclose_internal_commands(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
            main(["invalid-command"])

        self.assertEqual(raised.exception.code, ExitCode.USAGE_ERROR)
        self.assertIn("choose from init, scan, patch, doctor", stderr.getvalue())
        self.assertNotIn("inspect", stderr.getvalue())

    def test_banner_eye_axis_is_exactly_centered(self) -> None:
        lines = render_cli_banner().splitlines()
        axis_columns = {
            lines[2].index("|"),
            lines[3].index("O"),
            lines[4].index("|", 12),
            lines[6].index("|"),
            lines[7].index("V"),
        }

        self.assertEqual(axis_columns, {25})
        self.assertEqual(lines[5].index(".-----."), 22)

    def test_no_command_displays_only_identity_description_and_options(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            exit_code = main([])

        output = stdout.getvalue()
        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertIn("STRUCTURE FIRST. TRUST EARNED.", output)
        self.assertIn("Run deterministic AEGis analysis", output)
        self.assertIn("options:", output)
        self.assertIn(
            "--color {auto,always,never}  colors (default: auto; honors NO_COLOR)",
            output,
        )
        self.assertNotIn("{scan,inspect,doctor}", output)
        self.assertNotIn("Examples:", output)

    def test_full_help_owns_commands_and_does_not_repeat_the_identity(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout), self.assertRaises(SystemExit) as raised:
            main(["--help"])

        output = stdout.getvalue()
        self.assertEqual(raised.exception.code, ExitCode.SUCCESS)
        self.assertIn("USER COMMANDS:", output)
        self.assertIn(
            "scan [PROJECT]       Analyze a project; offers repair when findings exist",
            output,
        )
        self.assertIn(
            "PROJECT may be '.' or an explicit directory path",
            output,
        )
        self.assertIn(
            "doctor               Verify the local parser runtime and installation",
            output,
        )
        self.assertIn("PROJECT SPECIFICATION:", output)
        self.assertIn("OUTPUT:", output)
        self.assertIn("MISC:", output)
        self.assertIn("SCAN OPTIONS:", output)
        self.assertIn("--rule-policy development", output)
        self.assertIn("--fix", output)
        self.assertIn("--apply N", output)
        self.assertIn("REPAIR NEEDS:", output)
        self.assertIn("it is started if it is off", output)
        self.assertIn("EXAMPLES:", output)
        self.assertNotIn("inspect", output)
        self.assertNotIn("--stage", output)
        self.assertNotIn("--limit", output)
        self.assertNotIn("Examples:", output)
        self.assertNotIn("STRUCTURE FIRST. TRUST EARNED.", output)

    def test_internal_inspect_help_remains_available_when_explicitly_requested(
        self,
    ) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout), self.assertRaises(SystemExit) as raised:
            main(["inspect", "--help"])

        output = stdout.getvalue()
        self.assertEqual(raised.exception.code, ExitCode.SUCCESS)
        self.assertTrue(output.startswith("usage: aegis inspect"))
        self.assertIn("Inspect facts at a selected front-end boundary.", output)
        self.assertIn("--stage {validation,parsers,linking}", output)
        self.assertNotIn("verification", output)
        self.assertIn("--limit LIMIT", output)
        self.assertNotIn("STRUCTURE FIRST. TRUST EARNED.", output)

    def test_text_doctor_is_compact_and_does_not_repeat_the_identity(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            exit_code = main(["doctor"])

        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertTrue(stdout.getvalue().startswith("SYSTEM CHECK / LOCAL RUNTIME"))
        self.assertNotIn("STRUCTURE FIRST. TRUST EARNED.", stdout.getvalue())
        self.assertIn("SYSTEM CHECK / LOCAL RUNTIME", stdout.getvalue())

    def test_color_can_be_forced_for_text_but_never_contaminates_json(self) -> None:
        text_stdout = io.StringIO()
        with redirect_stdout(text_stdout):
            text_exit_code = main(["--color", "always", "doctor"])
        json_stdout = io.StringIO()
        with redirect_stdout(json_stdout):
            json_exit_code = main(["--color", "always", "doctor", "--format", "json"])

        self.assertEqual(text_exit_code, ExitCode.SUCCESS)
        self.assertEqual(json_exit_code, ExitCode.SUCCESS)
        self.assertIn("\x1b[", text_stdout.getvalue())
        self.assertNotIn("\x1b[", json_stdout.getvalue())
        self.assertEqual(json.loads(json_stdout.getvalue())["status"], "passed")

    def test_doctor_exercises_the_pinned_python_parser_stack(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            exit_code = main(["doctor", "--format", "json"])

        report = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["registered_languages"], ["python"])
        self.assertEqual(report["python_parser"]["parser_version"], "0.25.2")
        self.assertEqual(report["python_parser"]["grammar_abi_version"], 15)

    def test_text_scan_displays_a_tty_only_elapsed_timer(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "main.py").write_bytes(b"print('hello')\n")
            stdout = InteractiveStringIO()
            progress = InteractiveStringIO()
            with redirect_stdout(stdout), redirect_stderr(progress):
                exit_code = main(["--color", "never", "scan", directory])

        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertIn("STARTING", progress.getvalue())
        self.assertNotIn("[PASS] DISCOVERY", progress.getvalue())
        self.assertNotIn("SCAN COMPLETE", progress.getvalue())
        # One ANALYSIS row per phase: name, status, result, then its time.
        for phase in ("DISCOVERY", "VALIDATION", "PARSERS", "LINKING"):
            self.assertRegex(
                stdout.getvalue(),
                rf"{phase}\s+\[PASS\]\s+.*\s\d{{2}}:\d{{2}}\.\d{{3}}\n",
            )
        self.assertRegex(stdout.getvalue(), r"TOTAL\s+\[DONE\]\s+\d{2}:\d{2}\.\d{3}\n")
        self.assertRegex(stdout.getvalue(), r"STATUS  RESULT\s+TIME\n")

    def test_json_scan_suppresses_progress_even_on_a_tty(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "main.py").write_bytes(b"print('hello')\n")
            stdout = io.StringIO()
            progress = InteractiveStringIO()
            with redirect_stdout(stdout), redirect_stderr(progress):
                exit_code = main(["scan", directory, "--format", "json"])

        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertEqual(progress.getvalue(), "")
        self.assertEqual(json.loads(stdout.getvalue())["command"], "scan")

    def test_broken_file_outside_any_exclusion_fails_the_scan(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "main.py").write_bytes(b"print('hello')\n")
            broken_dir = Path(directory, "vendored_broken")
            broken_dir.mkdir()
            (broken_dir / "broken.py").write_bytes(b"def broken(:\n")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(["scan", directory, "--format", "json"])

        self.assertNotEqual(exit_code, ExitCode.SUCCESS)

    def test_exclude_flag_adds_to_not_replaces_default_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "main.py").write_bytes(b"print('hello')\n")
            broken_dir = Path(directory, "vendored_broken")
            broken_dir.mkdir()
            (broken_dir / "broken.py").write_bytes(b"def broken(:\n")
            git_dir = Path(directory, ".git")
            git_dir.mkdir()
            (git_dir / "also_broken.py").write_bytes(b"def broken(:\n")

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(
                    [
                        "scan",
                        directory,
                        "--format",
                        "json",
                        "--exclude",
                        "vendored_broken",
                    ]
                )

        # Success here proves three things at once: the explicit --exclude
        # kept vendored_broken/broken.py out of discovery, the always-on
        # default exclusions still kept .git/also_broken.py out too (an
        # explicit --exclude never replaces the built-in set), and main.py
        # was still analyzed normally.
        self.assertEqual(exit_code, ExitCode.SUCCESS)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["command"], "scan")
        self.assertEqual(
            report["execution_environment"]["scan_scope"]["mode"],
            "full_project",
        )

    def test_changed_only_skips_a_broken_committed_untouched_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            _init_test_git_repo(directory)
            broken = Path(directory, "broken.py")
            broken.write_bytes(b"def broken(:\n")
            main_file = Path(directory, "main.py")
            main_file.write_text("print('hello')\n")
            _git_commit_all(directory, "baseline")

            # Without --changed-only, the untouched broken file still fails
            # a plain scan -- establishes the skip below is real, not
            # incidental to an already-passing project.
            plain_stdout = io.StringIO()
            with redirect_stdout(plain_stdout):
                plain_exit_code = main(["scan", directory, "--format", "json"])
            self.assertNotEqual(plain_exit_code, ExitCode.SUCCESS)

            main_file.write_text("print('hello again')\n")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(
                    ["scan", directory, "--format", "json", "--changed-only"]
                )

        self.assertEqual(exit_code, ExitCode.VERIFICATION_INCONCLUSIVE)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["command"], "scan")
        self.assertEqual(report["coverage"]["security_verdict"], "inconclusive")
        self.assertEqual(
            report["execution_environment"]["scan_scope"]["mode"],
            "changed_worktree",
        )

    def test_changed_only_on_a_non_git_project_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "main.py").write_bytes(b"print('hello')\n")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(
                    ["scan", directory, "--format", "json", "--changed-only"]
                )

        self.assertEqual(exit_code, ExitCode.GIT_CAPTURE_ERROR)

    def test_second_scan_hits_the_parse_cache(self) -> None:
        with tempfile.TemporaryDirectory() as project_dir:
            Path(project_dir, "a.py").write_text("def a():\n    return 1\n")
            Path(project_dir, "b.py").write_text("def b():\n    return 2\n")

            with tempfile.TemporaryDirectory() as cache_home, patch(
                "local.sandbox.run_isolated_frontend.local_cache_root",
                return_value=Path(cache_home) / "parse",
            ):
                outputs: list[str] = []
                for _ in range(2):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        exit_code = main(
                            ["scan", project_dir, "--format", "json"]
                        )
                    self.assertEqual(exit_code, ExitCode.SUCCESS)
                    outputs.append(stdout.getvalue())

        first_cache = next(
            stage
            for stage in json.loads(outputs[0])["stages"]
            if stage["name"] == "parsers"
        )["metrics"]["parse_cache"]
        second_cache = next(
            stage
            for stage in json.loads(outputs[1])["stages"]
            if stage["name"] == "parsers"
        )["metrics"]["parse_cache"]
        self.assertEqual(first_cache, {"hits": 0, "misses": 2})
        self.assertEqual(second_cache, {"hits": 2, "misses": 0})

    def test_validation_inspection_does_not_run_the_parser(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "invalid.py").write_bytes(b"def broken(:\n")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(
                    [
                        "inspect",
                        directory,
                        "--stage",
                        "validation",
                        "--format",
                        "json",
                        "--limit",
                        "1",
                    ]
                )

        report = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertEqual(
            [stage["name"] for stage in report["stages"]],
            ["discovery", "validation"],
        )
        self.assertEqual(report["coverage"]["completed_through"], "validation")
        self.assertEqual(report["coverage"]["security_verdict"], "not_available")

    def test_parser_failure_has_a_stable_exit_code_and_json_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "invalid.py").write_bytes(b"def broken(:\n")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                exit_code = main(["scan", directory, "--format", "json"])

        error_report = json.loads(stderr.getvalue())
        self.assertEqual(exit_code, ExitCode.PARSER_ERROR)
        self.assertEqual(error_report["status"], "failed")
        self.assertEqual(error_report["error"]["category"], "parser_error")

    def test_missing_project_has_a_validation_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            missing = str(Path(directory, "missing"))
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                exit_code = main(["scan", missing])

        self.assertEqual(exit_code, ExitCode.VALIDATION_ERROR)
        self.assertIn("validation_error", stderr.getvalue())
        self.assertNotIn("STRUCTURE FIRST. TRUST EARNED.", stderr.getvalue())

    def test_multifile_scan_is_deterministic_and_never_claims_safe(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / "pkg"
            package.mkdir()
            (package / "__init__.py").write_bytes(b"")
            (package / "service.py").write_bytes(b"def execute():\n    return 1\n")
            (root / "app.py").write_bytes(
                b"from pkg.service import execute\nexecute()\n"
            )
            outputs: list[str] = []
            for _ in range(2):
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    exit_code = main(["scan", directory, "--format", "json"])
                self.assertEqual(exit_code, ExitCode.SUCCESS)
                outputs.append(stdout.getvalue())

        # parse_cache hit/miss counts legitimately differ between the cold
        # first run and the warm second run; everything else -- the actual
        # security-relevant content -- must still be byte-identical.
        reports = [json.loads(output) for output in outputs]
        for report_dict in reports:
            for stage in report_dict["stages"]:
                if stage["name"] == "parsers":
                    del stage["metrics"]["parse_cache"]
        self.assertEqual(reports[0], reports[1])
        report = reports[0]
        linking = next(
            stage for stage in report["stages"] if stage["name"] == "linking"
        )
        self.assertEqual(linking["metrics"]["edges"], 1)
        self.assertEqual(linking["metrics"]["resolved"], 1)
        self.assertEqual(report["status"], "front_end_passed")
        self.assertEqual(
            report["execution_environment"]["isolation"],
            "worker_process",
        )
        self.assertTrue(report["execution_environment"]["hard_resource_limits"])
        self.assertNotIn("safe", outputs[0].casefold())

    def test_project_cannot_shadow_the_trusted_worker_module(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shadow_package = root / "local" / "sandbox"
            shadow_package.mkdir(parents=True)
            (root / "local" / "__init__.py").write_bytes(b"")
            (shadow_package / "__init__.py").write_bytes(b"")
            (shadow_package / "worker.py").write_bytes(
                b"raise RuntimeError('untrusted worker imported')\n"
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(["scan", directory, "--format", "json"])

        self.assertEqual(exit_code, ExitCode.SUCCESS)
        report = json.loads(stdout.getvalue())
        self.assertEqual(
            report["execution_environment"]["isolation"],
            "worker_process",
        )
        self.assertEqual(
            report["schema_version"],
            "aegis.cli.frontend-report.v5",
        )


if __name__ == "__main__":
    unittest.main()
