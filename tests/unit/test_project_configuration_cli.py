"""End-to-end CLI proof for the versioned root-local project configuration."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from local.cli.exit_code import ExitCode
from local.cli.main import main
from local.config.constants import (
    DEFAULT_PROJECT_CONFIGURATION_CONTENT,
    MAX_PROJECT_CONFIGURATION_BYTES,
)


def _configuration(*, wall: int = 300, memory: int = 536_870_912, cpu: int = 300) -> str:
    return (
        'schema_version = "aegis.project/1.0.0"\n\n'
        '[analysis]\nlanguage = "python"\n\n'
        "[limits]\n"
        f"wall_timeout_seconds = {wall}\n"
        f"memory_limit_bytes = {memory}\n"
        f"cpu_limit_seconds = {cpu}\n"
    )


class ProjectConfigurationCLITests(unittest.TestCase):
    def test_init_creates_the_exact_default_without_overwriting(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                first_exit = main(["init", directory, "--format", "json"])
            target = Path(directory, "aegis.toml")
            first_bytes = target.read_bytes()

            stderr = io.StringIO()
            with redirect_stderr(stderr):
                second_exit = main(["init", directory, "--format", "json"])

        report = json.loads(stdout.getvalue())
        self.assertEqual(first_exit, ExitCode.SUCCESS)
        self.assertEqual(first_bytes, DEFAULT_PROJECT_CONFIGURATION_CONTENT)
        self.assertEqual(report["status"], "created")
        self.assertEqual(report["configuration"]["source"], "project_file")
        self.assertEqual(second_exit, ExitCode.CONFIGURATION_ERROR)
        self.assertIn("will not overwrite", stderr.getvalue())

    def test_scan_applies_reduced_limits_and_reports_file_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "main.py").write_text("value = 1\n", encoding="utf-8")
            (root / "aegis.toml").write_text(_configuration(), encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(["scan", directory, "--format", "json"])

        report = json.loads(stdout.getvalue())
        provenance = report["execution_environment"]["project_configuration"]
        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertEqual(report["schema_version"], "aegis.cli.frontend-report.v5")
        self.assertEqual(provenance["source"], "project_file")
        self.assertEqual(provenance["language"]["source"], "project_file")
        self.assertEqual(provenance["limits"]["wall_timeout_seconds"], 300.0)
        self.assertEqual(report["execution_environment"]["memory_limit_bytes"], 536_870_912)
        self.assertEqual(len(provenance["sha256"]), 64)

    def test_explicit_language_has_precedence_without_weakening_limits(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "main.py").write_text("value = 1\n", encoding="utf-8")
            (root / "aegis.toml").write_text(_configuration(), encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(
                    ["scan", directory, "--language", "python", "--format", "json"]
                )

        report = json.loads(stdout.getvalue())
        provenance = report["execution_environment"]["project_configuration"]
        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertEqual(provenance["language"]["source"], "command_line")
        self.assertEqual(provenance["limits"]["memory_limit_bytes"], 536_870_912)

    def test_no_config_ignores_a_malformed_file_and_records_the_decision(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "main.py").write_text("value = 1\n", encoding="utf-8")
            (root / "aegis.toml").write_text("not valid = [", encoding="utf-8")
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = main(
                    ["scan", directory, "--no-config", "--format", "json"]
                )

        report = json.loads(stdout.getvalue())
        provenance = report["execution_environment"]["project_configuration"]
        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertEqual(provenance["source"], "disabled")
        self.assertIsNone(provenance["path"])
        self.assertIsNone(provenance["sha256"])

    def test_malformed_or_policy_weakening_configuration_fails_closed(self) -> None:
        cases = (
            "not valid = [",
            _configuration(wall=601),
            _configuration(memory=4_294_967_296),
            _configuration() + "\n[rules]\ndisabled = [\"CWE-78\"]\n",
        )
        for content in cases:
            with self.subTest(content=content), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "main.py").write_text("value = 1\n", encoding="utf-8")
                (root / "aegis.toml").write_text(content, encoding="utf-8")
                stderr = io.StringIO()
                with redirect_stderr(stderr):
                    exit_code = main(["scan", directory, "--format", "json"])

            self.assertEqual(exit_code, ExitCode.CONFIGURATION_ERROR)
            self.assertIn("configuration_error", stderr.getvalue())

    def test_oversized_configuration_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "main.py").write_text("value = 1\n", encoding="utf-8")
            (root / "aegis.toml").write_bytes(
                b"x" * (MAX_PROJECT_CONFIGURATION_BYTES + 1)
            )
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                exit_code = main(["scan", directory, "--format", "json"])

        self.assertEqual(exit_code, ExitCode.CONFIGURATION_ERROR)

    def test_configuration_symlink_fails_closed_when_supported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "main.py").write_text("value = 1\n", encoding="utf-8")
            target = root / "real-config.toml"
            target.write_text(_configuration(), encoding="utf-8")
            try:
                os.symlink(target, root / "aegis.toml")
            except OSError as error:
                self.skipTest(f"Configuration symlinks unavailable: {error}")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                exit_code = main(["scan", directory, "--format", "json"])

        self.assertEqual(exit_code, ExitCode.CONFIGURATION_ERROR)
        self.assertIn("symbolic link", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
