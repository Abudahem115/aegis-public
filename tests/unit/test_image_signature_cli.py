"""Opt-in Cosign bundle-verification wiring and container gating."""

import io
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from core_engine.parsers import LanguageId
from local.cli.exit_code import ExitCode
from local.cli.main import main
from local.cli.pipeline_stage import PipelineStage
from local.docker.image_signature_error import ImageSignatureError
from local.sandbox.run_docker_frontend import run_docker_frontend
from tests.unit.test_docker_scan_sandbox import _DockerScanLifecycle


class _CosignAndDockerRunner:
    """Delegates docker/* to a real lifecycle mock; cosign/* to a fixed result."""

    def __init__(self, *, cosign_returncode: int = 0, cosign_stderr: str = "") -> None:
        self.docker = _DockerScanLifecycle()
        self.cosign_returncode = cosign_returncode
        self.cosign_stderr = cosign_stderr
        self.cosign_calls: list[list[str]] = []
        self.events: list[tuple[str, list[str]]] = []

    def __call__(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "cosign" in command[0].lower():
            self.cosign_calls.append(list(command))
            self.events.append(("cosign", list(command)))
            if command[1:3] == ["version", "--json"]:
                return subprocess.CompletedProcess(
                    command, 0, '{"gitVersion":"v3.1.3"}', ""
                )
            return subprocess.CompletedProcess(
                command, self.cosign_returncode, "", self.cosign_stderr
            )
        self.events.append(("docker", list(command)))
        return self.docker(command, **kwargs)


class ImageSignatureCliTests(unittest.TestCase):
    def test_container_cli_requires_signature_material_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text("value = 1\n", encoding="utf-8")
            stderr = io.StringIO()
            with (
                patch(
                    "local.cli.run_scan_command.run_docker_frontend",
                    side_effect=AssertionError("unsigned container must not run"),
                ),
                redirect_stderr(stderr),
            ):
                exit_code = main(
                    [
                        "scan",
                        directory,
                        "--isolation",
                        "container",
                        "--format",
                        "json",
                    ]
                )

        self.assertEqual(exit_code, ExitCode.SANDBOX_ERROR)
        self.assertIn("requires a verified", stderr.getvalue())

    def test_signature_options_are_rejected_for_process_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text("value = 1\n", encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                exit_code = main(
                    [
                        "scan",
                        directory,
                        "--signing-key",
                        "cosign.pub",
                        "--signature-bundle",
                        "image.sigstore.json",
                        "--format",
                        "json",
                    ]
                )

        self.assertEqual(exit_code, ExitCode.SANDBOX_ERROR)
        self.assertIn("require --isolation container", stderr.getvalue())

    def test_verify_called_with_resolved_digest_before_container_create(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            runner = _CosignAndDockerRunner(cosign_returncode=0)

            execution = run_docker_frontend(
                str(root),
                LanguageId.PYTHON,
                PipelineStage.LINKING,
                "scan",
                0,
                process_runner=runner,
                signing_key_path="cosign.pub",
                signature_path="image.sig",
            )

        self.assertEqual(execution.report["command"], "scan")
        self.assertEqual(len(runner.cosign_calls), 2)
        cosign_call = runner.cosign_calls[1]
        self.assertEqual(cosign_call[1], "verify-blob")
        self.assertEqual(cosign_call[cosign_call.index("--key") + 1], "cosign.pub")
        self.assertEqual(
            cosign_call[cosign_call.index("--bundle") + 1], "image.sig"
        )
        # cosign must run before any container is created.
        create_index = next(
            index
            for index, (kind, call) in enumerate(runner.events)
            if kind == "docker" and call[1:3] == ["container", "create"]
        )
        verify_index = next(
            index
            for index, (kind, call) in enumerate(runner.events)
            if kind == "cosign" and call[1] == "verify-blob"
        )
        self.assertLess(verify_index, create_index)

    def test_failing_verification_blocks_container_creation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            runner = _CosignAndDockerRunner(
                cosign_returncode=1, cosign_stderr="signature mismatch"
            )

            with self.assertRaises(ImageSignatureError):
                run_docker_frontend(
                    str(root),
                    LanguageId.PYTHON,
                    PipelineStage.LINKING,
                    "scan",
                    0,
                    process_runner=runner,
                    signing_key_path="cosign.pub",
                    signature_path="image.sig",
                )

        self.assertFalse(
            any(
                call[0][1:3] == ["container", "create"]
                for call in runner.docker.calls
            )
        )

    def test_neither_flag_never_calls_cosign(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            runner = _CosignAndDockerRunner()

            run_docker_frontend(
                str(root),
                LanguageId.PYTHON,
                PipelineStage.LINKING,
                "scan",
                0,
                process_runner=runner,
            )

        self.assertEqual(runner.cosign_calls, [])

    def test_scan_signing_key_without_signature_is_a_usage_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text("value = 1\n", encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(
                    [
                        "scan",
                        directory,
                        "--isolation",
                        "container",
                        "--signing-key",
                        "cosign.pub",
                        "--format",
                        "json",
                    ]
                )

        self.assertEqual(exit_code, ExitCode.SANDBOX_ERROR)

    def test_scan_signature_without_signing_key_is_a_usage_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text("value = 1\n", encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(
                    [
                        "scan",
                        directory,
                        "--isolation",
                        "container",
                        "--signature",
                        "image.sig",
                        "--format",
                        "json",
                    ]
                )

        self.assertEqual(exit_code, ExitCode.SANDBOX_ERROR)

    def test_scan_command_threads_both_flags_to_run_docker_frontend(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text("value = 1\n", encoding="utf-8")
            stdout = io.StringIO()
            with (
                patch(
                    "local.cli.run_scan_command.run_docker_frontend"
                ) as docker_frontend,
                redirect_stdout(stdout),
            ):
                docker_frontend.return_value.report = {
                    "command": "scan",
                    "project": {"root": directory, "language": "python"},
                    "execution_environment": {
                        "wall_timeout_seconds": 600.0,
                        "memory_limit_bytes": 2_147_483_648,
                        "cpu_limit_seconds": 600,
                    },
                    "coverage": {
                        "completed_through": "verification",
                        "security_verdict": "no_findings_detected",
                        "reason": "bounded fixture",
                        "finding_count": 0,
                        "completeness": "complete",
                        "execution_status": "complete",
                        "limitation_count": 0,
                        "family_coverage": None,
                    },
                }
                main(
                    [
                        "scan",
                        directory,
                        "--isolation",
                        "container",
                        "--signing-key",
                        "cosign.pub",
                        "--signature",
                        "image.sig",
                        "--format",
                        "json",
                    ]
                )

        _, kwargs = docker_frontend.call_args
        self.assertEqual(kwargs["signing_key_path"], "cosign.pub")
        self.assertEqual(kwargs["signature_path"], "image.sig")


if __name__ == "__main__":
    unittest.main()
