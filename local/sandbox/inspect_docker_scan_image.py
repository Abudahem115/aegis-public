"""Inspect and authenticate one preloaded Docker scan-engine image."""

import json
import subprocess  # nosec B404
from collections.abc import Callable, Mapping

from local.cli.get_cli_version import get_cli_version

from .constants import (
    DOCKER_SCAN_INSPECT_TIMEOUT_SECONDS,
    MAX_WORKER_STDERR_CHARS,
    SCAN_IMAGE_PROTOCOL_LABEL,
    SCAN_IMAGE_PROTOCOL_MAX_LABEL,
    SCAN_IMAGE_VERSION_LABEL,
    SCAN_WORKER_PROTOCOL_VERSION,
    SUPPORTED_WORKER_PROTOCOL_VERSIONS,
)
from .docker_scan_image import DockerScanImage
from .sandbox_execution_error import SandboxExecutionError


def inspect_docker_scan_image(
    image_reference: str,
    *,
    docker_executable: str = "docker",
    process_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    process_environment: Mapping[str, str] | None = None,
) -> DockerScanImage:
    """Resolve a tag once and require the expected Linux worker contract labels."""

    if (
        not isinstance(image_reference, str)
        or not image_reference.strip()
        or len(image_reference) > 512
        or any(ord(character) < 32 for character in image_reference)
    ):
        raise SandboxExecutionError("The Docker scan image reference is invalid.")
    environment = dict(process_environment) if process_environment is not None else None
    try:
        completed = process_runner(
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
            timeout=DOCKER_SCAN_INSPECT_TIMEOUT_SECONDS,
            check=False,
            env=environment,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SandboxExecutionError(
            "The Docker scan image could not be inspected.",
            type(error).__name__,
        ) from error
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout)[:MAX_WORKER_STDERR_CHARS]
        raise SandboxExecutionError(
            "The Docker scan image is not locally available.",
            detail,
        )
    try:
        facts = json.loads(completed.stdout)
        image_id = str(facts["Id"])
        operating_system = str(facts["Os"])
        architecture = str(facts["Architecture"])
        config = facts["Config"]
        labels = config["Labels"]
        protocol_version = str(labels[SCAN_IMAGE_PROTOCOL_LABEL])
        # Optional by design: absent means the image predates the capability
        # label and speaks the baseline protocol only.
        raw_max_protocol = labels.get(SCAN_IMAGE_PROTOCOL_MAX_LABEL)
        max_protocol_version = (
            None if raw_max_protocol is None else str(raw_max_protocol)
        )
        aegis_version = str(labels[SCAN_IMAGE_VERSION_LABEL])
    except (json.JSONDecodeError, KeyError, TypeError) as error:
        raise SandboxExecutionError(
            "The Docker scan image metadata violated its contract.",
            type(error).__name__,
        ) from error
    digest = image_id.removeprefix("sha256:")
    if (
        operating_system != "linux"
        or not architecture
        or not image_id.startswith("sha256:")
        or len(digest) != 64
        or any(character not in "0123456789abcdef" for character in digest)
    ):
        raise SandboxExecutionError(
            "The Docker scan image must be a content-addressed Linux image."
        )
    if protocol_version != SCAN_WORKER_PROTOCOL_VERSION:
        raise SandboxExecutionError(
            "The Docker scan image uses an incompatible worker protocol.",
            (
                f"Expected: {SCAN_WORKER_PROTOCOL_VERSION}; "
                f"actual: {protocol_version}."
            ),
        )
    if (
        max_protocol_version is not None
        and max_protocol_version not in SUPPORTED_WORKER_PROTOCOL_VERSIONS
    ):
        raise SandboxExecutionError(
            "The Docker scan image advertises an unknown maximum worker protocol.",
            f"Actual: {max_protocol_version}.",
        )
    expected_version = get_cli_version()
    if aegis_version != expected_version:
        raise SandboxExecutionError(
            "The Docker scan image does not match the installed AEGis version.",
            f"Expected: {expected_version}; actual: {aegis_version}.",
        )
    return DockerScanImage(
        reference=image_reference,
        image_id=image_id,
        operating_system=operating_system,
        architecture=architecture,
        protocol_version=protocol_version,
        max_protocol_version=max_protocol_version,
        aegis_version=aegis_version,
    )
