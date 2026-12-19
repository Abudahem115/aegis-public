"""M23 contracts for Docker-isolated full-project scans."""

import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import cast
from unittest.mock import patch

from core_engine.parsers import LanguageId
from local.cli.exit_code import ExitCode
from local.cli.get_cli_version import get_cli_version
from local.cli.main import main
from local.cli.pipeline_stage import PipelineStage
from local.docker.local_docker_error import LocalDockerError
from local.sandbox.constants import (
    DEFAULT_SCAN_IMAGE,
    DOCKER_PARSE_CACHE_ROOT,
    SCAN_IMAGE_PROTOCOL_LABEL,
    SCAN_IMAGE_PROTOCOL_MAX_LABEL,
    SCAN_IMAGE_VERSION_LABEL,
    SCAN_WORKER_PROTOCOL_VERSION,
)
from local.sandbox.run_docker_doctor import run_docker_doctor
from local.sandbox.run_docker_frontend import run_docker_frontend
from local.sandbox.sandbox_execution_error import SandboxExecutionError
from local.sandbox.sandbox_resource_limit_error import SandboxResourceLimitError


class _DockerScanLifecycle:
    def __init__(
        self,
        *,
        image_protocol: str = SCAN_WORKER_PROTOCOL_VERSION,
        image_max_protocol: str | None = None,
        response_protocol: str = SCAN_WORKER_PROTOCOL_VERSION,
        docker_endpoint: str = "npipe:////./pipe/docker_engine",
        timeout: bool = False,
        oom_killed: bool = False,
        report_command: str = "scan",
    ) -> None:
        self.image_protocol = image_protocol
        self.image_max_protocol = image_max_protocol
        self.response_protocol = response_protocol
        self.docker_endpoint = docker_endpoint
        self.timeout = timeout
        self.oom_killed = oom_killed
        self.report_command = report_command
        self.calls: list[tuple[list[str], str | None]] = []
        self.environments: list[dict[str, str]] = []

    def __call__(self, command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        input_text = kwargs.get("input")
        self.calls.append((list(command), input_text if isinstance(input_text, str) else None))
        environment = kwargs.get("env")
        if isinstance(environment, dict):
            typed_environment = cast(dict[object, object], environment)
            self.environments.append(
                {
                    str(key): str(value)
                    for key, value in typed_environment.items()
                }
            )
        if command[1:3] == ["context", "inspect"]:
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps(self.docker_endpoint),
                "",
            )
        if command[1:3] == ["image", "inspect"]:
            facts = {
                "Id": "sha256:" + ("a" * 64),
                "Os": "linux",
                "Architecture": "amd64",
                "Config": {
                    "Labels": {
                        SCAN_IMAGE_PROTOCOL_LABEL: self.image_protocol,
                        SCAN_IMAGE_VERSION_LABEL: get_cli_version(),
                        **(
                            {}
                            if self.image_max_protocol is None
                            else {
                                SCAN_IMAGE_PROTOCOL_MAX_LABEL: (
                                    self.image_max_protocol
                                )
                            }
                        ),
                    }
                },
            }
            return subprocess.CompletedProcess(command, 0, json.dumps(facts), "")
        if command[1:3] == ["container", "create"]:
            return subprocess.CompletedProcess(command, 0, "container-id", "")
        if command[1:3] == ["container", "start"]:
            if self.timeout:
                raise subprocess.TimeoutExpired(command, 1.0)
            response: dict[str, object] = {
                "protocol_version": self.response_protocol,
                "status": "passed",
                "report": {
                    "schema_version": "aegis.cli.frontend-report.v4",
                    "command": self.report_command,
                    "status": "front_end_passed",
                    "project": {"root": "/workspace", "language": "python"},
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
                    "stages": [],
                    "parser_provenance": None,
                    "warnings": [],
                    "details": {
                        "limit": 0,
                        "files": [],
                        "files_truncated": False,
                        "modules": [],
                        "modules_truncated": False,
                        "edges": [],
                        "edges_truncated": False,
                    },
                },
                "phase_timings": [
                    ["discovery", 0.01],
                    ["validation", 0.01],
                    ["parsers", 0.01],
                    ["linking", 0.01],
                    ["verification", 0.01],
                ],
                "worker_duration_seconds": 0.05,
            }
            if self.report_command == "doctor":
                response["report"] = {"status": "passed"}
                response["phase_timings"] = []
            return subprocess.CompletedProcess(command, 0, json.dumps(response), "")
        if command[1:3] == ["container", "inspect"]:
            state = {
                "ExitCode": 137 if self.oom_killed else 0,
                "OOMKilled": self.oom_killed,
                "Error": "",
            }
            return subprocess.CompletedProcess(command, 0, json.dumps(state), "")
        if command[1:3] in (["container", "kill"], ["container", "rm"]):
            return subprocess.CompletedProcess(command, 0, "", "")
        raise AssertionError(f"Unexpected Docker command: {command}")


class DockerScanSandboxTests(unittest.TestCase):
    def test_scan_uses_exact_image_and_locked_down_container(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            lifecycle = _DockerScanLifecycle()

            with patch.dict(os.environ, {"DOCKER_HOST": "tcp://remote:2375"}):
                execution = run_docker_frontend(
                    str(root),
                    LanguageId.PYTHON,
                    PipelineStage.VERIFICATION,
                    "scan",
                    0,
                    process_runner=lifecycle,
                )

        environment = execution.report["execution_environment"]
        self.assertEqual(environment["isolation"], "docker_container")
        self.assertEqual(environment["network_mode"], "none")
        self.assertEqual(environment["filesystem_mode"], "read_only_root_and_project")
        self.assertEqual(environment["image_id"], "sha256:" + ("a" * 64))
        self.assertEqual(execution.report["project"]["root"], str(root.resolve()))

        create_call = next(call for call, _ in lifecycle.calls if call[1:3] == ["container", "create"])
        create_text = " ".join(create_call)
        for required in (
            "--pull never",
            "--log-driver none",
            "--interactive",
            "--network none",
            "--ipc none",
            "--read-only",
            "--cap-drop ALL",
            "no-new-privileges:true",
            "--memory-swap 2147483648",
            "--user 65534:65534",
            "bind-propagation=rprivate",
            "bind-recursive=readonly",
            "--entrypoint python",
        ):
            self.assertIn(required, create_text)
        self.assertIn("sha256:" + ("a" * 64), create_call)
        self.assertNotIn("aegis-scan-engine:0.1.0", create_call)
        self.assertFalse(any("docker.sock" in value for value in create_call))
        self.assertTrue(lifecycle.environments)
        self.assertTrue(
            all("DOCKER_HOST" not in environment for environment in lifecycle.environments)
        )

        start_request = next(payload for call, payload in lifecycle.calls if call[1:3] == ["container", "start"])
        request = json.loads(start_request or "{}")
        self.assertEqual(request["project_path"], "/workspace")
        self.assertEqual(request["parse_cache_root"], DOCKER_PARSE_CACHE_ROOT)
        self.assertEqual(request["protocol_version"], SCAN_WORKER_PROTOCOL_VERSION)
        self.assertTrue(any(call[1:3] == ["container", "rm"] for call, _ in lifecycle.calls))

    def test_image_protocol_mismatch_fails_before_container_creation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            lifecycle = _DockerScanLifecycle(image_protocol="obsolete")
            with self.assertRaises(SandboxExecutionError):
                run_docker_frontend(
                    directory,
                    LanguageId.PYTHON,
                    PipelineStage.VERIFICATION,
                    "scan",
                    0,
                    process_runner=lifecycle,
                )

        self.assertFalse(any(call[1:3] == ["container", "create"] for call, _ in lifecycle.calls))

    def test_remote_docker_endpoint_is_rejected_before_image_inspection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            lifecycle = _DockerScanLifecycle(docker_endpoint="tcp://remote:2375")
            with self.assertRaises(LocalDockerError):
                run_docker_frontend(
                    directory,
                    LanguageId.PYTHON,
                    PipelineStage.VERIFICATION,
                    "scan",
                    0,
                    process_runner=lifecycle,
                )

        self.assertFalse(any(call[1:3] == ["image", "inspect"] for call, _ in lifecycle.calls))

    def test_response_protocol_mismatch_is_rejected_and_removed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            lifecycle = _DockerScanLifecycle(response_protocol="forged")
            with self.assertRaises(SandboxExecutionError):
                run_docker_frontend(
                    directory,
                    LanguageId.PYTHON,
                    PipelineStage.VERIFICATION,
                    "scan",
                    0,
                    process_runner=lifecycle,
                )

        self.assertTrue(any(call[1:3] == ["container", "rm"] for call, _ in lifecycle.calls))

    def test_timeout_kills_and_removes_container(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            lifecycle = _DockerScanLifecycle(timeout=True)
            with self.assertRaises(SandboxResourceLimitError):
                run_docker_frontend(
                    directory,
                    LanguageId.PYTHON,
                    PipelineStage.VERIFICATION,
                    "scan",
                    0,
                    wall_timeout_seconds=1.0,
                    process_runner=lifecycle,
                )

        commands = [call[1:3] for call, _ in lifecycle.calls]
        self.assertIn(["container", "kill"], commands)
        self.assertIn(["container", "rm"], commands)

    def test_oom_is_a_resource_failure_not_a_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            lifecycle = _DockerScanLifecycle(oom_killed=True)
            with self.assertRaises(SandboxResourceLimitError):
                run_docker_frontend(
                    directory,
                    LanguageId.PYTHON,
                    PipelineStage.VERIFICATION,
                    "scan",
                    0,
                    process_runner=lifecycle,
                )

    def test_cli_never_falls_back_when_container_execution_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text("value = 1\n", encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                patch(
                    "local.cli.run_scan_command.run_docker_frontend",
                    side_effect=SandboxExecutionError("container unavailable"),
                ),
                patch(
                    "local.cli.run_scan_command.run_isolated_frontend",
                    side_effect=AssertionError("process fallback must not run"),
                ),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                exit_code = main(
                    [
                        "scan",
                        directory,
                        "--isolation",
                        "container",
                        "--allow-unsigned-engine-image",
                        "--format",
                        "json",
                    ]
                )

        self.assertEqual(exit_code, ExitCode.SANDBOX_ERROR)
        self.assertEqual(stdout.getvalue(), "")
        error = json.loads(stderr.getvalue())
        self.assertEqual(error["exit_code"], int(ExitCode.SANDBOX_ERROR))

    def test_inspect_command_runs_inside_the_container(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            lifecycle = _DockerScanLifecycle(report_command="inspect")

            execution = run_docker_frontend(
                str(root),
                LanguageId.PYTHON,
                PipelineStage.LINKING,
                "inspect",
                0,
                process_runner=lifecycle,
            )

        self.assertEqual(execution.report["command"], "inspect")
        environment = execution.report["execution_environment"]
        self.assertEqual(environment["isolation"], "docker_container")

    def test_cli_inspect_isolation_container_selects_the_docker_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text("value = 1\n", encoding="utf-8")
            stdout = io.StringIO()
            with (
                patch(
                    "local.cli.run_inspect_command.run_isolated_frontend",
                    side_effect=AssertionError("process path must not run"),
                ),
                patch(
                    "local.cli.run_inspect_command.run_docker_frontend"
                ) as docker_frontend,
                redirect_stdout(stdout),
            ):
                docker_frontend.return_value.report = {"command": "inspect"}
                exit_code = main(
                    [
                        "inspect",
                        directory,
                        "--isolation",
                        "container",
                        "--allow-unsigned-engine-image",
                        "--format",
                        "json",
                    ]
                )

        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertEqual(docker_frontend.call_count, 1)
        _, kwargs = docker_frontend.call_args
        self.assertEqual(kwargs["image_reference"], DEFAULT_SCAN_IMAGE)
        self.assertEqual(json.loads(stdout.getvalue())["command"], "inspect")

    def test_doctor_runs_inside_the_container_with_a_placeholder_mount(self) -> None:
        lifecycle = _DockerScanLifecycle(report_command="doctor")

        execution = run_docker_doctor(process_runner=lifecycle)

        self.assertEqual(execution.report["status"], "passed")
        self.assertNotIn("project", execution.report)
        environment = execution.report["execution_environment"]
        self.assertEqual(environment["isolation"], "docker_container")
        create_call = next(
            call for call, _ in lifecycle.calls if call[1:3] == ["container", "create"]
        )
        create_text = " ".join(create_call)
        self.assertIn("aegis-doctor-", create_text)

    def test_cli_doctor_isolation_container_selects_the_docker_path(self) -> None:
        stdout = io.StringIO()
        with (
            patch(
                "local.cli.run_doctor_command.run_isolated_doctor",
                side_effect=AssertionError("process path must not run"),
            ),
            patch(
                "local.cli.run_doctor_command.run_docker_doctor"
            ) as docker_doctor,
            redirect_stdout(stdout),
        ):
            docker_doctor.return_value.report = {"command": "doctor"}
            exit_code = main(
                [
                    "doctor",
                    "--isolation",
                    "container",
                    "--allow-unsigned-engine-image",
                    "--format",
                    "json",
                ]
            )

        self.assertEqual(exit_code, ExitCode.SUCCESS)
        self.assertEqual(docker_doctor.call_count, 1)
        _, kwargs = docker_doctor.call_args
        self.assertEqual(kwargs["image_reference"], DEFAULT_SCAN_IMAGE)
        self.assertEqual(json.loads(stdout.getvalue())["command"], "doctor")

    def test_scan_dockerfile_requires_explicit_base_and_hashed_dependencies(self) -> None:
        project_root = Path(__file__).resolve().parents[2]
        dockerfile = (project_root / "docker" / "scan" / "Dockerfile").read_text(
            encoding="utf-8"
        )

        self.assertIn("ARG PYTHON_BASE_IMAGE\n", dockerfile)
        self.assertNotIn("ARG PYTHON_BASE_IMAGE=", dockerfile)
        self.assertIn("--require-hashes", dockerfile)
        self.assertIn("USER 65534:65534", dockerfile)

    def test_offline_release_scripts_bind_archive_signature_and_image_id(self) -> None:
        project_root = Path(__file__).resolve().parents[2]
        build_script = (
            project_root / "docker" / "scan" / "build_release_bundle.ps1"
        ).read_text(encoding="utf-8")
        install_script = (
            project_root / "docker" / "scan" / "install_release_bundle.ps1"
        ).read_text(encoding="utf-8")

        for script in (build_script, install_script):
            self.assertIn("Cosign must be >= 3.1.3 and < 4.0.0", script)
            self.assertIn("verify-blob", script)
            self.assertIn("--bundle", script)
            self.assertIn("engine-image.digest.txt", script)
            self.assertIn("Remove-Item -LiteralPath \"Env:$variableName\"", script)
            self.assertIn("docker context inspect", script)
            self.assertIn("StartsWith('npipe://')", script)
            self.assertIn("StartsWith('unix://')", script)
        self.assertIn("AEGIS_SCAN_PROTOCOL=aegis.frontend-worker/2.0.0", build_script)
        self.assertIn("SourceCommit", build_script)
        self.assertIn("status --porcelain=v1 --untracked-files=all", build_script)
        self.assertIn("engine_content_hash", build_script)
        self.assertIn("docker container cp", build_script)
        self.assertIn("Built image content differs", build_script)
        self.assertIn("release-provenance.json", build_script)
        self.assertIn("docker image save", build_script)
        self.assertIn("SHA256SUMS", build_script)
        self.assertIn("signing-config create", build_script)
        self.assertIn("--signing-config", build_script)
        self.assertIn(".offline-signing-config.json", build_script)
        self.assertNotIn("--tlog-upload=false", build_script)
        self.assertIn("docker image load", install_script)
        self.assertIn("release-provenance.json", install_script)
        self.assertIn("Release provenance does not match", install_script)
        self.assertIn("TrustedPublicKeySha256", install_script)
        self.assertIn(
            "does not match the independently trusted SHA-256 pin",
            install_script,
        )
        self.assertIn("$loadedImageId -ne $expectedImageId", install_script)
        pin_check_index = install_script.index("$actualPublicKeySha256 -ne")
        verify_index = install_script.index("& $CosignExecutable verify-blob")
        load_index = install_script.index("& docker image load")
        self.assertLess(pin_check_index, verify_index)
        self.assertLess(verify_index, load_index)


if __name__ == "__main__":
    unittest.main()
