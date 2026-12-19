"""Run the structural front end behind a bounded subprocess boundary."""

import os

# Import is intentional: this module is the subprocess trust boundary.
import subprocess  # nosec B404
import sys
from pathlib import Path
from time import monotonic

from core_engine.exceptions import ParserExecutionError, ParserResourceLimitError
from core_engine.parsers import LanguageId
from local.cache.local_cache_root import local_cache_root
from local.cli.pipeline_stage import PipelineStage
from local.cli.rule_policy import RulePolicy

from .attach_windows_job_limits import attach_windows_job_limits
from .close_windows_job import close_windows_job
from .constants import (
    DEFAULT_CPU_LIMIT_SECONDS,
    DEFAULT_MEMORY_LIMIT_BYTES,
    DEFAULT_WALL_TIMEOUT_SECONDS,
    MAX_WORKER_STDERR_CHARS,
)
from .create_frontend_worker_request import create_frontend_worker_request
from .isolated_execution import IsolatedExecution
from .parse_frontend_worker_response import parse_frontend_worker_response


def run_isolated_frontend(
    project_path: str,
    language_id: LanguageId,
    stop_after: PipelineStage,
    command: str,
    detail_limit: int,
    wall_timeout_seconds: float = DEFAULT_WALL_TIMEOUT_SECONDS,
    memory_limit_bytes: int = DEFAULT_MEMORY_LIMIT_BYTES,
    cpu_limit_seconds: int = DEFAULT_CPU_LIMIT_SECONDS,
    excluded_dirs: tuple[str, ...] = (),
    changed_relative_paths: tuple[str, ...] | None = None,
    benchmark_evidence: bool = False,
    rule_policy: RulePolicy = RulePolicy.REVIEWED,
    experimental_project_code: bool = False,
) -> IsolatedExecution:
    """Return a report from a killable worker with bounded protocol data."""

    if wall_timeout_seconds <= 0:
        raise ValueError("wall_timeout_seconds must be greater than zero.")
    if memory_limit_bytes <= 0 or cpu_limit_seconds <= 0:
        raise ValueError("Worker CPU and memory limits must be greater than zero.")
    request = create_frontend_worker_request(
        os.fspath(project_path),
        language_id,
        stop_after,
        command,
        detail_limit,
        memory_limit_bytes,
        cpu_limit_seconds,
        str(local_cache_root()),
        excluded_dirs,
        changed_relative_paths,
        benchmark_evidence,
        rule_policy,
        experimental_project_code,
    )
    trusted_package_root = str(Path(__file__).resolve().parents[2])
    environment = os.environ.copy()
    for variable_name in (
        "PYTHONBREAKPOINT",
        "PYTHONHOME",
        "PYTHONINSPECT",
        "PYTHONSTARTUP",
    ):
        environment.pop(variable_name, None)
    environment["PYTHONPATH"] = trusted_package_root
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONNOUSERSITE"] = "1"
    environment["PYTHONSAFEPATH"] = "1"
    creation_flags = 0
    if os.name == "nt":
        creation_flags = (
            subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
        )
    started_at = monotonic()
    # The executable and argv are fixed, and no shell is involved.
    process = subprocess.Popen(  # nosec B603
        [sys.executable, "-P", "-m", "local.sandbox.worker"],
        cwd=trusted_package_root,
        env=environment,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="backslashreplace",
        creationflags=creation_flags,
        start_new_session=os.name != "nt",
    )
    try:
        job_handle = attach_windows_job_limits(
            process.pid,
            memory_limit_bytes,
            cpu_limit_seconds,
        )
    except Exception as error:
        process.kill()
        process.communicate()
        raise ParserExecutionError(
            "The isolated parser worker could not be resource-limited.",
            f"{type(error).__name__}: {error}",
        ) from error
    try:
        try:
            stdout, stderr = process.communicate(
                input=request,
                timeout=wall_timeout_seconds,
            )
        except subprocess.TimeoutExpired as error:
            process.kill()
            process.communicate()
            raise ParserResourceLimitError(
                "The isolated parser worker exceeded its wall-clock deadline.",
                f"Deadline: {wall_timeout_seconds:.3f} seconds.",
            ) from error
    finally:
        close_windows_job(job_handle)
    total_duration_seconds = max(0.0, monotonic() - started_at)
    if process.returncode != 0:
        raise ParserExecutionError(
            "The isolated parser worker terminated unexpectedly.",
            (
                f"Exit code: {process.returncode}; stderr: "
                f"{stderr[:MAX_WORKER_STDERR_CHARS]}"
            ),
        )
    return parse_frontend_worker_response(
        stdout,
        total_duration_seconds,
        {
            "isolation": "worker_process",
            "wall_timeout_seconds": wall_timeout_seconds,
            "memory_limit_bytes": memory_limit_bytes,
            "cpu_limit_seconds": cpu_limit_seconds,
            "hard_resource_limits": os.name in {"nt", "posix"},
            "resource_limit_backend": (
                "windows_job_object" if os.name == "nt" else "posix_rlimit"
            ),
            "filesystem_mode": "validated_read_only_access",
            "network_mode": "engine_has_no_network_operations",
        },
        expected_command=command,
        expected_project_code_preview=experimental_project_code,
    )
