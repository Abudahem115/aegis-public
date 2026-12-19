"""Build the fixed Docker create argv for one full-project scan."""

from pathlib import Path

from .constants import (
    DOCKER_SCAN_CPUS,
    DOCKER_SCAN_PIDS_LIMIT,
    DOCKER_SCAN_PROJECT_ROOT,
    DOCKER_SCAN_TMPFS_BYTES,
    DOCKER_SCAN_WORKER_CODE,
)


def build_docker_scan_create_command(
    docker_executable: str,
    container_name: str,
    image_id: str,
    project_root: Path,
    memory_limit_bytes: int,
) -> tuple[str, ...]:
    """Return argv with no shell, network, writable project, or mutable image tag."""

    project_mount = (
        f"type=bind,source={project_root},target={DOCKER_SCAN_PROJECT_ROOT},"
        "readonly,bind-propagation=rprivate,bind-recursive=readonly"
    )
    return (
        docker_executable,
        "container",
        "create",
        "--name",
        container_name,
        "--pull",
        "never",
        "--log-driver",
        "none",
        "--interactive",
        "--network",
        "none",
        "--ipc",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        str(DOCKER_SCAN_PIDS_LIMIT),
        "--memory",
        str(memory_limit_bytes),
        "--memory-swap",
        str(memory_limit_bytes),
        "--cpus",
        DOCKER_SCAN_CPUS,
        "--user",
        "65534:65534",
        "--ulimit",
        "core=0:0",
        "--ulimit",
        "nofile=1024:1024",
        "--tmpfs",
        (
            "/aegis-tmp:rw,noexec,nosuid,nodev,mode=1777,"
            f"size={DOCKER_SCAN_TMPFS_BYTES}"
        ),
        "--workdir",
        DOCKER_SCAN_PROJECT_ROOT,
        "--env",
        "PYTHONDONTWRITEBYTECODE=1",
        "--env",
        "PYTHONNOUSERSITE=1",
        "--env",
        "TMPDIR=/aegis-tmp",
        "--hostname",
        "aegis-scan",
        "--init",
        "--no-healthcheck",
        "--stop-timeout",
        "1",
        "--label",
        "io.aegis.role=scan-worker",
        "--mount",
        project_mount,
        "--entrypoint",
        "python",
        image_id,
        "-I",
        "-c",
        DOCKER_SCAN_WORKER_CODE,
    )
