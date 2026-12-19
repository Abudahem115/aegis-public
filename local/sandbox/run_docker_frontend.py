"""Run the complete AEGis project pipeline inside a locked-down container."""

import json
import secrets
import subprocess  # nosec B404
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from time import monotonic
from typing import Any, cast

from core_engine.parsers import LanguageId
from local.cli.pipeline_stage import PipelineStage
from local.cli.rule_policy import RulePolicy
from local.docker.create_local_docker_environment import (
    create_local_docker_environment,
)
from local.docker.resolve_cosign_executable import resolve_cosign_executable
from local.docker.validate_local_docker_endpoint import validate_local_docker_endpoint
from local.docker.verify_image_digest_signature import verify_image_digest_signature

from .build_docker_scan_create_command import build_docker_scan_create_command
from .constants import (
    BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION,
    DEFAULT_CPU_LIMIT_SECONDS,
    DEFAULT_MEMORY_LIMIT_BYTES,
    DEFAULT_SCAN_IMAGE,
    DEFAULT_WALL_TIMEOUT_SECONDS,
    DOCKER_PARSE_CACHE_ROOT,
    DOCKER_SCAN_CONTROL_TIMEOUT_SECONDS,
    DOCKER_SCAN_PROJECT_ROOT,
    MAX_WORKER_STDERR_CHARS,
)
from .create_frontend_worker_request import create_frontend_worker_request
from .inspect_docker_scan_image import inspect_docker_scan_image
from .isolated_execution import IsolatedExecution
from .parse_frontend_worker_response import parse_frontend_worker_response
from .sandbox_execution_error import SandboxExecutionError
from .sandbox_resource_limit_error import SandboxResourceLimitError


def run_docker_frontend(
    project_path: str,
    language_id: LanguageId,
    stop_after: PipelineStage,
    command: str,
    detail_limit: int,
    *,
    image_reference: str = DEFAULT_SCAN_IMAGE,
    wall_timeout_seconds: float = DEFAULT_WALL_TIMEOUT_SECONDS,
    memory_limit_bytes: int = DEFAULT_MEMORY_LIMIT_BYTES,
    cpu_limit_seconds: int = DEFAULT_CPU_LIMIT_SECONDS,
    docker_executable: str = "docker",
    process_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    excluded_dirs: tuple[str, ...] = (),
    changed_relative_paths: tuple[str, ...] | None = None,
    signing_key_path: str | None = None,
    signature_path: str | None = None,
    benchmark_evidence: bool = False,
    rule_policy: RulePolicy = RulePolicy.REVIEWED,
) -> IsolatedExecution:
    """Return a full report only after a content-bound no-network Docker run."""

    if wall_timeout_seconds <= 0:
        raise ValueError("wall_timeout_seconds must be greater than zero.")
    if memory_limit_bytes <= 0 or cpu_limit_seconds <= 0:
        raise ValueError("Worker CPU and memory limits must be greater than zero.")
    try:
        root = Path(project_path).resolve(strict=True)
    except OSError as error:
        raise SandboxExecutionError(
            "The Docker scan project root could not be resolved.",
            type(error).__name__,
        ) from error
    if not root.is_dir() or "," in str(root):
        raise SandboxExecutionError(
            "The Docker scan project root is invalid or contains an unsupported comma."
        )

    started_at = monotonic()
    docker_environment = create_local_docker_environment()
    docker_endpoint = validate_local_docker_endpoint(
        docker_executable,
        process_runner,
        docker_environment,
    )
    image = inspect_docker_scan_image(
        image_reference,
        docker_executable=docker_executable,
        process_runner=process_runner,
        process_environment=docker_environment,
    )
    if benchmark_evidence and (
        image.max_protocol_version != BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION
    ):
        # Refused after inspection but before any container exists: an image
        # that does not advertise v3 runs a worker that would reject the
        # request, and a container started only to fail is still a container.
        raise SandboxExecutionError(
            "The Docker scan image does not support benchmark evidence.",
            (
                f"Required worker protocol: "
                f"{BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION}; image maximum: "
                f"{image.max_protocol_version or 'baseline only'}."
            ),
        )
    if signing_key_path is not None and signature_path is not None:
        verify_image_digest_signature(
            image.image_id,
            signing_key_path,
            signature_path,
            cosign_executable=resolve_cosign_executable(),
            process_runner=process_runner,
        )
    request = create_frontend_worker_request(
        DOCKER_SCAN_PROJECT_ROOT,
        language_id,
        stop_after,
        command,
        detail_limit,
        memory_limit_bytes,
        cpu_limit_seconds,
        DOCKER_PARSE_CACHE_ROOT,
        excluded_dirs,
        changed_relative_paths,
        benchmark_evidence,
        rule_policy,
    )
    container_name = f"aegis-scan-{secrets.token_hex(8)}"
    create_command = build_docker_scan_create_command(
        docker_executable,
        container_name,
        image.image_id,
        root,
        memory_limit_bytes,
    )
    created = False
    stdout = ""
    state: dict[str, object] | None = None
    try:
        try:
            created_result = process_runner(
                list(create_command),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=DOCKER_SCAN_CONTROL_TIMEOUT_SECONDS,
                check=False,
                env=docker_environment,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SandboxExecutionError(
                "The Docker scan container could not be created.",
                type(error).__name__,
            ) from error
        if created_result.returncode != 0:
            detail = (created_result.stderr or created_result.stdout)[
                :MAX_WORKER_STDERR_CHARS
            ]
            raise SandboxExecutionError(
                "The Docker scan container could not be created.",
                detail,
            )
        created = True
        try:
            started_result = process_runner(
                [
                    docker_executable,
                    "container",
                    "start",
                    "--attach",
                    "--interactive",
                    container_name,
                ],
                input=request,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=wall_timeout_seconds,
                check=False,
                env=docker_environment,
            )
        except subprocess.TimeoutExpired as error:
            with suppress(OSError, subprocess.TimeoutExpired):
                process_runner(
                    [docker_executable, "container", "kill", container_name],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=DOCKER_SCAN_CONTROL_TIMEOUT_SECONDS,
                    check=False,
                    env=docker_environment,
                )
            raise SandboxResourceLimitError(
                "The Docker scan exceeded its wall-clock deadline.",
                f"Deadline: {wall_timeout_seconds:.3f} seconds.",
            ) from error
        except OSError as error:
            raise SandboxExecutionError(
                "The Docker scan container could not be started.",
                type(error).__name__,
            ) from error
        stdout = started_result.stdout
        try:
            state_result = process_runner(
                [
                    docker_executable,
                    "container",
                    "inspect",
                    container_name,
                    "--format",
                    "{{json .State}}",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=DOCKER_SCAN_CONTROL_TIMEOUT_SECONDS,
                check=False,
                env=docker_environment,
            )
            if state_result.returncode != 0:
                raise SandboxExecutionError(
                    "The Docker scan state could not be inspected.",
                    (state_result.stderr or state_result.stdout)[
                        :MAX_WORKER_STDERR_CHARS
                    ],
                )
            raw_state: object = json.loads(state_result.stdout)
            if not isinstance(raw_state, dict):
                raise TypeError("Container state must be an object.")
            state = cast(dict[str, Any], raw_state)
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, TypeError) as error:
            raise SandboxExecutionError(
                "The Docker scan state violated its contract.",
                type(error).__name__,
            ) from error
        if bool(state.get("OOMKilled")):
            raise SandboxResourceLimitError(
                "The Docker scan exceeded its memory limit.",
                f"Limit: {memory_limit_bytes} bytes.",
            )
        state_error = state.get("Error")
        exit_code_value = state.get("ExitCode")
        if isinstance(exit_code_value, bool) or not isinstance(exit_code_value, int):
            raise SandboxExecutionError(
                "The Docker scan state omitted a valid exit code."
            )
        exit_code = exit_code_value
        if state_error or exit_code != 0 or started_result.returncode != 0:
            detail = (started_result.stderr or str(state_error))[
                :MAX_WORKER_STDERR_CHARS
            ]
            raise SandboxExecutionError(
                "The Docker scan worker terminated unexpectedly.",
                f"Exit code: {exit_code}; detail: {detail}",
            )
    finally:
        if created:
            with suppress(OSError, subprocess.TimeoutExpired):
                process_runner(
                    [
                        docker_executable,
                        "container",
                        "rm",
                        "--force",
                        container_name,
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=DOCKER_SCAN_CONTROL_TIMEOUT_SECONDS,
                    check=False,
                    env=docker_environment,
                )
    duration = max(0.0, monotonic() - started_at)
    return parse_frontend_worker_response(
        stdout,
        duration,
        {
            "isolation": "docker_container",
            "image_reference": image.reference,
            "image_id": image.image_id,
            "image_architecture": image.architecture,
            "docker_endpoint": docker_endpoint,
            "worker_protocol_version": image.protocol_version,
            "wall_timeout_seconds": wall_timeout_seconds,
            "memory_limit_bytes": memory_limit_bytes,
            "cpu_limit_seconds": cpu_limit_seconds,
            "hard_resource_limits": True,
            "resource_limit_backend": "docker_cgroups_and_rlimit",
            "filesystem_mode": "read_only_root_and_project",
            "network_mode": "none",
            "capabilities": "none",
            "privilege_escalation": "disabled",
            "image_signature_verification": (
                "cosign_v3_bundle"
                if signing_key_path is not None and signature_path is not None
                else "explicitly_bypassed_by_internal_caller"
            ),
        },
        expected_command=command,
        presentation_project_root=str(root),
    )
