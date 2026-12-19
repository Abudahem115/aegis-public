"""Reject Docker contexts that resolve through a remote transport."""

import json
import subprocess  # nosec B404
from collections.abc import Callable, Mapping

from .constants import (
    DOCKER_ENDPOINT_INSPECT_TIMEOUT_SECONDS,
    MAX_DOCKER_ENDPOINT_DETAIL_CHARS,
)
from .local_docker_error import LocalDockerError


def validate_local_docker_endpoint(
    docker_executable: str,
    process_runner: Callable[..., subprocess.CompletedProcess[str]],
    process_environment: Mapping[str, str],
) -> str:
    """Return a local socket endpoint or fail before any container operation."""

    try:
        completed = process_runner(
            [
                docker_executable,
                "context",
                "inspect",
                "--format",
                "{{json .Endpoints.docker.Host}}",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=DOCKER_ENDPOINT_INSPECT_TIMEOUT_SECONDS,
            check=False,
            env=dict(process_environment),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise LocalDockerError(
            "The local Docker endpoint could not be inspected.",
            type(error).__name__,
        ) from error
    if completed.returncode != 0:
        raise LocalDockerError(
            "The local Docker endpoint could not be inspected.",
            (completed.stderr or completed.stdout)[
                :MAX_DOCKER_ENDPOINT_DETAIL_CHARS
            ],
        )
    try:
        endpoint = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise LocalDockerError(
            "The Docker endpoint metadata violated its contract."
        ) from error
    if not isinstance(endpoint, str) or not endpoint.startswith(("npipe://", "unix://")):
        raise LocalDockerError(
            "AEGis requires a local Docker socket.",
            "TCP, SSH, and other remote Docker endpoints are not accepted.",
        )
    return endpoint
