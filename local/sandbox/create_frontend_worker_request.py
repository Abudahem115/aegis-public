"""Create the single bounded request shared by process and Docker workers."""

import json
import os

from core_engine.parsers import LanguageId
from local.cli.pipeline_stage import PipelineStage
from local.cli.rule_policy import RulePolicy
from local.project_code_preview.constants import PROJECT_CODE_PREVIEW_PROTOCOL
from local.project_code_preview.validate_project_code_preview_policy import (
    validate_project_code_preview_policy,
)

from .constants import (
    BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION,
    MAX_CHANGED_PATH_ENTRIES,
    MAX_EXCLUDED_DIR_ENTRIES,
    MAX_WORKER_REQUEST_BYTES,
    RULE_POLICY_WORKER_PROTOCOL_VERSION,
    SCAN_WORKER_PROTOCOL_VERSION,
)
from .sandbox_execution_error import SandboxExecutionError


def create_frontend_worker_request(
    project_path: str,
    language_id: LanguageId,
    stop_after: PipelineStage,
    command: str,
    detail_limit: int,
    memory_limit_bytes: int,
    cpu_limit_seconds: int,
    parse_cache_root: str,
    excluded_dirs: tuple[str, ...] = (),
    changed_relative_paths: tuple[str, ...] | None = None,
    benchmark_evidence: bool = False,
    rule_policy: RulePolicy = RulePolicy.REVIEWED,
    experimental_project_code: bool = False,
) -> str:
    """Return canonical JSON only when it fits the worker protocol budget."""

    validate_project_code_preview_policy(
        experimental_project_code,
        "json",
        "process",
        benchmark_evidence,
        changed_relative_paths is not None,
        stop_after,
        command,
        rule_policy,
    )
    if memory_limit_bytes <= 0 or cpu_limit_seconds <= 0:
        raise ValueError("Worker CPU and memory limits must be greater than zero.")
    if detail_limit < 0:
        raise ValueError("detail_limit must not be negative.")
    if experimental_project_code and (
        type(detail_limit) is not int or detail_limit != 0
    ):
        raise ValueError(
            "Project-code preview uses only its dedicated diagnostic projection."
        )
    if benchmark_evidence and rule_policy is not RulePolicy.REVIEWED:
        # Benchmark evidence must come from the reviewed policy. Producing it
        # under development rules would put unreviewed detections into the
        # measurement path, which is the one thing the frozen-engine protocol
        # exists to prevent -- and the two protocol versions cannot both be
        # sent, so this would otherwise resolve silently to one of them.
        raise ValueError(
            "Benchmark evidence requires the reviewed rule policy; "
            f"{rule_policy.value} was requested."
        )
    if not isinstance(parse_cache_root, str) or not parse_cache_root or "\x00" in parse_cache_root:
        raise ValueError("parse_cache_root must be a non-empty path without NUL.")
    if len(excluded_dirs) > MAX_EXCLUDED_DIR_ENTRIES:
        raise ValueError(
            "excluded_dirs exceeds the worker protocol entry limit: "
            f"{len(excluded_dirs)} > {MAX_EXCLUDED_DIR_ENTRIES}."
        )
    if any(
        not isinstance(name, str) or not name or "\x00" in name
        for name in excluded_dirs
    ):
        raise ValueError("excluded_dirs entries must be non-empty strings.")
    if changed_relative_paths is not None:
        if len(changed_relative_paths) > MAX_CHANGED_PATH_ENTRIES:
            raise ValueError(
                "changed_relative_paths exceeds the worker protocol entry "
                f"limit: {len(changed_relative_paths)} > "
                f"{MAX_CHANGED_PATH_ENTRIES}."
            )
        if any(
            not isinstance(path, str) or not path or "\x00" in path
            for path in changed_relative_paths
        ):
            raise ValueError(
                "changed_relative_paths entries must be non-empty strings."
            )
    # v2 is the frozen, forever-unchanged wire format that the already-built
    # container image's worker still expects: emitting it byte-for-byte
    # unless benchmark_evidence is actually requested keeps every ordinary
    # scan (process or container) exactly as before this field existed --
    # sending "benchmark_evidence": false to the v2-only frozen container
    # worker would make it reject every plain container scan, not just
    # evidence requests.
    payload: dict[str, object] = {
        "changed_relative_paths": (
            None if changed_relative_paths is None else list(changed_relative_paths)
        ),
        "command": command,
        "cpu_limit_seconds": cpu_limit_seconds,
        "detail_limit": detail_limit,
        "excluded_dirs": list(excluded_dirs),
        "language_id": language_id.value,
        "memory_limit_bytes": memory_limit_bytes,
        "parse_cache_root": parse_cache_root,
        "project_path": os.fspath(project_path),
        "protocol_version": SCAN_WORKER_PROTOCOL_VERSION,
        "stop_after": stop_after.value,
    }
    # Same discipline as benchmark_evidence: say nothing on the wire unless the
    # caller asked for something other than the default, so an ordinary scan is
    # byte-identical to what it was before this field existed.
    if rule_policy is not RulePolicy.REVIEWED:
        payload["rule_policy"] = rule_policy.value
        payload["protocol_version"] = RULE_POLICY_WORKER_PROTOCOL_VERSION
    if benchmark_evidence:
        payload["benchmark_evidence"] = True
        payload["protocol_version"] = BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION
    if experimental_project_code:
        payload["experimental_project_code"] = True
        payload["protocol_version"] = PROJECT_CODE_PREVIEW_PROTOCOL
    request = json.dumps(
        payload,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )
    request_size = len(request.encode("utf-8"))
    if request_size > MAX_WORKER_REQUEST_BYTES:
        raise SandboxExecutionError(
            "The isolated worker request exceeded its protocol limit.",
            f"Size: {request_size}; limit: {MAX_WORKER_REQUEST_BYTES} bytes.",
        )
    return request
