"""Create a Docker CLI environment that cannot inherit remote routing."""

import os


def create_local_docker_environment() -> dict[str, str]:
    """Return the host environment without Docker endpoint override variables."""

    environment = os.environ.copy()
    for variable_name in (
        "DOCKER_CERT_PATH",
        "DOCKER_CONTEXT",
        "DOCKER_HOST",
        "DOCKER_TLS_VERIFY",
    ):
        environment.pop(variable_name, None)
    return environment
