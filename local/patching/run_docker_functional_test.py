"""Run project-supplied Python unittests inside a locked-down Docker container."""

import json
import secrets
import subprocess  # nosec B404
import tempfile
from collections.abc import Callable
from contextlib import suppress
from hashlib import sha256
from pathlib import Path, PurePosixPath
from time import monotonic

from local.docker.create_local_docker_environment import (
    create_local_docker_environment,
)
from local.docker.local_docker_error import LocalDockerError
from local.docker.validate_local_docker_endpoint import validate_local_docker_endpoint

from .constants import (
    BEHAVIOR_EXAMPLE_RUNNER_ID,
    DEFAULT_FUNCTIONAL_TEST_TIMEOUT_SECONDS,
    FUNCTIONAL_TEST_CPUS,
    FUNCTIONAL_TEST_MEMORY_BYTES,
    FUNCTIONAL_TEST_PIDS_LIMIT,
    FUNCTIONAL_TEST_RUNNER_ID,
    FUNCTIONAL_TEST_TMPFS_BYTES,
)
from .create_functional_test_result import create_functional_test_result
from .functional_test_phase import FunctionalTestPhase
from .functional_test_result import FunctionalTestResult
from .functional_test_status import FunctionalTestStatus


def run_docker_functional_test(
    phase: FunctionalTestPhase,
    project_root: str,
    image_reference: str,
    relative_path: str | None = None,
    replacement_content: bytes | None = None,
    wall_timeout_seconds: float = DEFAULT_FUNCTIONAL_TEST_TIMEOUT_SECONDS,
    docker_executable: str = "docker",
    process_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    behavior_contract: bytes | None = None,
) -> FunctionalTestResult:
    """Return outcome-only unittest evidence from a no-network read-only container."""

    started_at = monotonic()
    image_id = ""
    contract_digest = (
        sha256(behavior_contract).hexdigest()
        if isinstance(behavior_contract, bytes) and behavior_contract
        else ""
    )
    container_name = f"aegis-patch-test-{secrets.token_hex(8)}"
    root = Path(project_root).resolve(strict=True)
    trusted_runner = Path(__file__).with_name("docker_unittest_runner.py").resolve()
    contract_runner = Path(__file__).with_name("run_contract_cases.py").resolve()
    trace_runner = Path(__file__).with_name("target_line_trace.py").resolve()
    if (
        not root.is_dir()
        or not image_reference.strip()
        or wall_timeout_seconds <= 0
        or "," in str(root)
        or "," in str(trusted_runner)
        or (behavior_contract is not None and (
            not isinstance(behavior_contract, bytes)
            or not 0 < len(behavior_contract) <= 16_384
            or "," in str(contract_runner)
            or "," in str(trace_runner)
        ))
    ):
        return create_functional_test_result(
            phase,
            FunctionalTestStatus.ERROR,
            image_reference or "<empty>",
            image_id,
            None,
            False,
            monotonic() - started_at,
            "Docker test configuration is invalid or contains an unsupported comma path.",
        )
    normalized: PurePosixPath | None = None
    if (relative_path is None) != (replacement_content is None):
        return create_functional_test_result(
            phase,
            FunctionalTestStatus.ERROR,
            image_reference,
            image_id,
            None,
            False,
            monotonic() - started_at,
            "Patch overlay path and content must be provided together.",
        )
    if relative_path is not None:
        normalized = PurePosixPath(relative_path)
        if normalized.is_absolute() or ".." in normalized.parts:
            return create_functional_test_result(
                phase,
                FunctionalTestStatus.ERROR,
                image_reference,
                image_id,
                None,
                False,
                monotonic() - started_at,
                "Patch overlay path is not a safe project-relative path.",
            )
    docker_environment = create_local_docker_environment()
    try:
        validate_local_docker_endpoint(
            docker_executable,
            process_runner,
            docker_environment,
        )
    except LocalDockerError as error:
        return create_functional_test_result(
            phase,
            FunctionalTestStatus.ERROR,
            image_reference,
            image_id,
            None,
            False,
            monotonic() - started_at,
            error.message,
        )
    try:
        inspected = process_runner(
            [
                docker_executable,
                "image",
                "inspect",
                image_reference,
                "--format",
                "{{json .}}",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
            env=docker_environment,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return create_functional_test_result(
            phase,
            FunctionalTestStatus.ERROR,
            image_reference,
            image_id,
            None,
            False,
            monotonic() - started_at,
            f"Docker image inspection failed: {type(error).__name__}.",
        )
    if inspected.returncode != 0:
        return create_functional_test_result(
            phase,
            FunctionalTestStatus.ERROR,
            image_reference,
            image_id,
            None,
            False,
            monotonic() - started_at,
            f"Docker could not inspect the image: {inspected.stderr or inspected.stdout}",
        )
    try:
        image_facts = json.loads(inspected.stdout)
        image_id = str(image_facts["Id"])
        image_os = str(image_facts["Os"])
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        return create_functional_test_result(
            phase,
            FunctionalTestStatus.ERROR,
            image_reference,
            image_id,
            None,
            False,
            monotonic() - started_at,
            f"Docker image metadata was malformed: {type(error).__name__}.",
        )
    if image_os != "linux" or not image_id.startswith("sha256:"):
        return create_functional_test_result(
            phase,
            FunctionalTestStatus.ERROR,
            image_reference,
            image_id,
            None,
            False,
            monotonic() - started_at,
            "Functional tests require a content-addressed Linux container image.",
        )
    created = False
    exit_code: int | None = None
    detail = ""
    with tempfile.TemporaryDirectory(prefix="aegis-functional-overlay-") as overlay:
        mounts = [
            f"type=bind,source={root},target=/workspace,readonly",
            f"type=bind,source={trusted_runner},target=/aegis-runner/runner.py,readonly",
        ]
        if behavior_contract is not None:
            contract_file = Path(overlay, "contract.json")
            contract_file.write_bytes(behavior_contract)
            mounts.extend(
                (
                    f"type=bind,source={contract_file},target=/aegis-contract/contract.json,readonly",
                    f"type=bind,source={contract_runner},target=/aegis-runner/run_contract_cases.py,readonly",
                    f"type=bind,source={trace_runner},target=/aegis-runner/target_line_trace.py,readonly",
                )
            )
        if normalized is not None and replacement_content is not None:
            overlay_file = Path(overlay, "patched-source.py")
            overlay_file.write_bytes(replacement_content)
            if "," in str(overlay_file):
                return create_functional_test_result(
                    phase,
                    FunctionalTestStatus.ERROR,
                    image_reference,
                    image_id,
                    None,
                    False,
                    monotonic() - started_at,
                    "Temporary patch overlay path contains an unsupported comma.",
                )
            mounts.append(
                "type=bind,source="
                f"{overlay_file},target=/workspace/{normalized.as_posix()},readonly"
            )
        create_command = [
            docker_executable,
            "container",
            "create",
            "--name",
            container_name,
            "--log-driver",
            "none",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            str(FUNCTIONAL_TEST_PIDS_LIMIT),
            "--memory",
            str(FUNCTIONAL_TEST_MEMORY_BYTES),
            "--cpus",
            FUNCTIONAL_TEST_CPUS,
            "--user",
            "65534:65534",
            "--tmpfs",
            f"/aegis-tmp:rw,noexec,nosuid,nodev,size={FUNCTIONAL_TEST_TMPFS_BYTES}",
            "--workdir",
            "/workspace",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--env",
            "PYTHONNOUSERSITE=1",
            "--env",
            "TMPDIR=/aegis-tmp",
            "--env",
            f"AEGIS_TEST_PHASE={phase.value}",
            "--entrypoint",
            "python",
        ]
        for mount in mounts:
            create_command.extend(("--mount", mount))
        create_command.extend((image_id, "-I", "/aegis-runner/runner.py"))
        try:
            created_result = process_runner(
                create_command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
                env=docker_environment,
            )
            if created_result.returncode != 0:
                detail = f"Docker container creation failed: {created_result.stderr or created_result.stdout}"
            else:
                created = True
                started_result = process_runner(
                    [docker_executable, "container", "start", container_name],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    check=False,
                    env=docker_environment,
                )
                if started_result.returncode != 0:
                    detail = f"Docker container start failed: {started_result.stderr or started_result.stdout}"
                else:
                    try:
                        waited = process_runner(
                            [docker_executable, "container", "wait", container_name],
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=wall_timeout_seconds,
                            check=False,
                            env=docker_environment,
                        )
                    except subprocess.TimeoutExpired:
                        process_runner(
                            [docker_executable, "container", "kill", container_name],
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=30,
                            check=False,
                            env=docker_environment,
                        )
                        detail = "Functional tests exceeded their wall-clock deadline."
                    else:
                        if waited.returncode != 0:
                            detail = (
                                f"Docker wait failed: {waited.stderr or waited.stdout}"
                            )
                        else:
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
                                timeout=30,
                                check=False,
                                env=docker_environment,
                            )
                            if state_result.returncode != 0:
                                detail = f"Docker state inspection failed: {state_result.stderr or state_result.stdout}"
                            else:
                                state = json.loads(state_result.stdout)
                                exit_code = int(state["ExitCode"])
                                if bool(state.get("OOMKilled")):
                                    detail = "Functional-test container exceeded its memory limit."
                                    exit_code = None
                                elif str(state.get("Error", "")):
                                    detail = f"Functional-test container error: {state['Error']}"
                                    exit_code = None
        except (
            OSError,
            subprocess.TimeoutExpired,
            json.JSONDecodeError,
            KeyError,
            TypeError,
            ValueError,
        ) as error:
            detail = f"Docker functional-test lifecycle failed: {type(error).__name__}."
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
                        timeout=30,
                        check=False,
                        env=docker_environment,
                    )
    if exit_code == 0:
        status = FunctionalTestStatus.PASSED
        tests_discovered = True
        detail = (
            "Confirmed behavior examples passed in the isolated container."
            if behavior_contract is not None
            else "At least one unittest passed in the isolated container."
        )
    elif exit_code == 1 or (
        behavior_contract is not None and exit_code in {7, 8, 9}
    ):
        status = FunctionalTestStatus.FAILED
        tests_discovered = True
        detail = {
            7: "A behavior example could not invoke or evaluate the target function.",
            8: "A behavior example returned a different value from the confirmed expectation.",
            9: "Behavior examples did not execute the original patch line.",
        }.get(exit_code, "One or more discovered unittests failed.")
    elif exit_code == 5:
        status = FunctionalTestStatus.NOT_RUN
        tests_discovered = False
        detail = "No Python unittest was discovered; patch application is blocked."
    elif exit_code == 6 and behavior_contract is not None:
        status = FunctionalTestStatus.ERROR
        tests_discovered = False
        detail = "Trusted behavior-example runner could not load or validate its contract."
    else:
        status = FunctionalTestStatus.ERROR
        tests_discovered = False
        detail = detail or f"Functional-test runner exited unexpectedly: {exit_code}."
    return create_functional_test_result(
        phase,
        status,
        image_reference,
        image_id,
        exit_code,
        tests_discovered,
        monotonic() - started_at,
        detail,
        contract_digest,
        BEHAVIOR_EXAMPLE_RUNNER_ID if behavior_contract is not None else FUNCTIONAL_TEST_RUNNER_ID,
    )
