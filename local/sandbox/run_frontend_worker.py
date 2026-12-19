"""Execute one front-end request inside the isolated worker process."""

import json
import sys
from functools import partial
from pathlib import Path
from threading import Lock
from time import monotonic
from typing import Any, cast

from core_engine.exceptions import (
    AEGisBaseException,
    LinkerError,
    ParserError,
    ValidationError,
)
from core_engine.parsers import LanguageId
from local.cli.derive_security_verdict import derive_security_verdict
from local.cli.frontend_result_to_benchmark_evidence_dict import (
    frontend_result_to_benchmark_evidence_dict,
)
from local.cli.frontend_result_to_dict import frontend_result_to_dict
from local.cli.frontend_result_to_dict_v4 import frontend_result_to_dict_v4
from local.cli.pipeline_stage import PipelineStage
from local.cli.record_scan_phase_event import record_scan_phase_event
from local.cli.rule_policy import RulePolicy
from local.cli.run_project_frontend import run_project_frontend
from local.cli.scan_phase import ScanPhase
from local.cli.scan_timing_state import ScanTimingState
from local.project_code_preview.constants import PROJECT_CODE_PREVIEW_PROTOCOL
from local.project_code_preview.validate_project_code_preview_policy import (
    validate_project_code_preview_policy,
)

from .apply_posix_resource_limits import apply_posix_resource_limits
from .constants import (
    BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION,
    MAX_CHANGED_PATH_ENTRIES,
    MAX_EXCLUDED_DIR_ENTRIES,
    MAX_WORKER_REQUEST_BYTES,
    MAX_WORKER_RESPONSE_BYTES,
    RULE_POLICY_WORKER_PROTOCOL_VERSION,
    SCAN_WORKER_PROTOCOL_VERSION,
)
from .read_cgroup_memory_peak import read_cgroup_memory_peak


def run_frontend_worker() -> int:
    """Read one bounded JSON request and write one bounded JSON response."""

    raw_request = sys.stdin.buffer.read(MAX_WORKER_REQUEST_BYTES + 1)
    if len(raw_request) > MAX_WORKER_REQUEST_BYTES:
        raise ValueError("Isolated worker request exceeds its protocol limit.")
    decoded_request: object = json.loads(raw_request.decode("utf-8"))
    if not isinstance(decoded_request, dict):
        raise ValueError("Isolated worker request root must be an object.")
    request = cast("dict[str, object]", decoded_request)
    # v2 is frozen forever: the already-built container image's worker is
    # v2-only, so its exact key set can never gain a member. v3 is strictly
    # additive (v2 keys plus benchmark_evidence) and only ever produced by
    # create_frontend_worker_request when benchmark_evidence=True.
    v2_request_keys = {
        "changed_relative_paths",
        "command",
        "cpu_limit_seconds",
        "detail_limit",
        "excluded_dirs",
        "language_id",
        "memory_limit_bytes",
        "parse_cache_root",
        "project_path",
        "protocol_version",
        "stop_after",
    }
    protocol_version = request.get("protocol_version")
    if protocol_version == SCAN_WORKER_PROTOCOL_VERSION:
        expected_request_keys = v2_request_keys
    elif protocol_version == RULE_POLICY_WORKER_PROTOCOL_VERSION:
        expected_request_keys = v2_request_keys | {"rule_policy"}
    elif protocol_version == BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION:
        expected_request_keys = v2_request_keys | {"benchmark_evidence"}
    elif protocol_version == PROJECT_CODE_PREVIEW_PROTOCOL:
        expected_request_keys = v2_request_keys | {
            "experimental_project_code",
            "rule_policy",
        }
    else:
        raise ValueError("Isolated worker protocol version is incompatible.")
    if set(request) != expected_request_keys:
        raise ValueError("Isolated worker request keys are incompatible.")
    if protocol_version == BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION:
        if request["benchmark_evidence"] is not True:
            raise ValueError(
                "Isolated worker request benchmark_evidence is malformed."
            )
        benchmark_evidence = True
    else:
        benchmark_evidence = False
    project_code_preview = protocol_version == PROJECT_CODE_PREVIEW_PROTOCOL
    if project_code_preview and request["experimental_project_code"] is not True:
        raise ValueError("The project-code preview requires an explicit true flag.")
    response_protocol = (
        PROJECT_CODE_PREVIEW_PROTOCOL
        if project_code_preview
        else SCAN_WORKER_PROTOCOL_VERSION
    )
    command = request["command"]
    project_path = request["project_path"]
    language_id = request["language_id"]
    stop_after = request["stop_after"]
    detail_limit = request["detail_limit"]
    memory_limit_bytes = request["memory_limit_bytes"]
    cpu_limit_seconds = request["cpu_limit_seconds"]
    if not isinstance(command, str) or command not in {"doctor", "inspect", "scan"}:
        raise ValueError("Isolated worker request command is malformed.")
    # doctor never runs the pipeline and inspect never reaches verification,
    # so neither can produce evidence. Rejecting here beats returning a
    # "passed" response whose requested evidence block is silently absent.
    if benchmark_evidence and command != "scan":
        raise ValueError(
            "Isolated worker benchmark_evidence is only valid for scan."
        )
    if (
        not isinstance(project_path, str)
        or "\x00" in project_path
        or (command != "doctor" and not project_path)
    ):
        raise ValueError("Isolated worker request project_path is malformed.")
    if not isinstance(language_id, str):
        raise ValueError("Isolated worker request language_id is malformed.")
    if not isinstance(stop_after, str):
        raise ValueError("Isolated worker request stop_after is malformed.")
    raw_rule_policy = request.get("rule_policy", RulePolicy.REVIEWED.value)
    if raw_rule_policy not in {value.value for value in RulePolicy}:
        raise ValueError("Isolated worker request rule_policy is malformed.")
    rule_policy = RulePolicy(raw_rule_policy)
    if project_code_preview:
        validate_project_code_preview_policy(
            True,
            "json",
            "process",
            benchmark_evidence,
            request["changed_relative_paths"] is not None,
            PipelineStage(stop_after),
            command,
            rule_policy,
        )
    if (
        not isinstance(detail_limit, int)
        or isinstance(detail_limit, bool)
        or detail_limit < 0
        or (project_code_preview and detail_limit != 0)
    ):
        raise ValueError("Isolated worker request detail_limit is malformed.")
    if (
        not isinstance(memory_limit_bytes, int)
        or isinstance(memory_limit_bytes, bool)
        or memory_limit_bytes <= 0
    ):
        raise ValueError("Isolated worker request memory_limit_bytes is malformed.")
    if (
        not isinstance(cpu_limit_seconds, int)
        or isinstance(cpu_limit_seconds, bool)
        or cpu_limit_seconds <= 0
    ):
        raise ValueError("Isolated worker request cpu_limit_seconds is malformed.")
    parse_cache_root = request["parse_cache_root"]
    if (
        not isinstance(parse_cache_root, str)
        or not parse_cache_root
        or "\x00" in parse_cache_root
    ):
        raise ValueError("Isolated worker request parse_cache_root is malformed.")
    apply_posix_resource_limits(memory_limit_bytes, cpu_limit_seconds)

    started_at = monotonic()
    state = ScanTimingState(
        lock=Lock(),
        current_phase=None,
        current_phase_started_at=started_at,
        completed_durations={},
    )
    try:
        if command == "doctor":
            from local.cli.run_doctor_checks import run_doctor_checks

            report = run_doctor_checks()
        else:
            raw_excluded_dirs = request["excluded_dirs"]
            if not isinstance(raw_excluded_dirs, list):
                raise ValueError("Isolated worker request excluded_dirs is malformed.")
            raw_excluded_dirs = cast("list[object]", raw_excluded_dirs)
            if len(raw_excluded_dirs) > MAX_EXCLUDED_DIR_ENTRIES:
                raise ValueError("Isolated worker request has too many exclusions.")
            validated_excluded_dirs: list[str] = []
            for raw_name in raw_excluded_dirs:
                if (
                    not isinstance(raw_name, str)
                    or not raw_name
                    or "\x00" in raw_name
                ):
                    raise ValueError(
                        "Isolated worker request excluded_dirs is malformed."
                    )
                validated_excluded_dirs.append(raw_name)
            excluded_dirs = tuple(validated_excluded_dirs)
            raw_changed_paths = request["changed_relative_paths"]
            changed_relative_paths: frozenset[str] | None
            if raw_changed_paths is None:
                changed_relative_paths = None
            elif isinstance(raw_changed_paths, list):
                raw_changed_paths = cast("list[object]", raw_changed_paths)
                if len(raw_changed_paths) > MAX_CHANGED_PATH_ENTRIES:
                    raise ValueError(
                        "Isolated worker request has too many changed paths."
                    )
                validated_changed_paths: list[str] = []
                for raw_path in raw_changed_paths:
                    if (
                        not isinstance(raw_path, str)
                        or not raw_path
                        or "\x00" in raw_path
                    ):
                        raise ValueError(
                            "Isolated worker request changed_relative_paths "
                            "is malformed."
                        )
                    validated_changed_paths.append(raw_path)
                changed_relative_paths = frozenset(validated_changed_paths)
            else:
                raise ValueError(
                    "Isolated worker request changed_relative_paths is malformed."
                )
            # Absent means the reviewed policy, so a v2 request keeps meaning
            # exactly what it meant. Anything unrecognised is refused rather
            # than silently downgraded to the default: a caller that asked for
            # a different policy must not be told it got one it did not.
            result = run_project_frontend(
                project_path,
                LanguageId(language_id),
                PipelineStage(stop_after),
                partial(record_scan_phase_event, state),
                excluded_dirs=excluded_dirs,
                changed_relative_paths=changed_relative_paths,
                parse_cache_root=Path(parse_cache_root),
                rule_policy=rule_policy,
            )
            if result.completed_stage is PipelineStage.VERIFICATION:
                verdict = derive_security_verdict(result.verification_result)
                report = frontend_result_to_dict_v4(
                    result,
                    command,
                    detail_limit,
                    verdict,
                )
                if benchmark_evidence:
                    evidence = frontend_result_to_benchmark_evidence_dict(result)
                    if evidence is None:
                        raise ValueError(
                            "Benchmark evidence was requested but verification "
                            "produced no result to report."
                        )
                    report["benchmark_evidence"] = evidence
                if project_code_preview:
                    from local.project_code_preview.run_project_code_preview import (
                        run_project_code_preview,
                    )

                    preview_started = monotonic()
                    report = run_project_code_preview(result, report)
                    state.completed_durations[ScanPhase.VERIFICATION] += max(
                        0.0, monotonic() - preview_started
                    )
            else:
                # Never silently drop requested evidence: a run that stopped
                # short of verification has none to give, and saying so beats
                # returning a report that looks complete.
                if benchmark_evidence or project_code_preview:
                    raise ValueError(
                        "Benchmark evidence requires a completed verification "
                        f"stage; this run stopped at {result.completed_stage.value}."
                    )
                report = frontend_result_to_dict(
                    result,
                    command,
                    detail_limit,
                )
        response: dict[str, Any] = {
            "protocol_version": response_protocol,
            "status": "passed",
            "report": report,
            "phase_timings": (
                []
                if command == "doctor"
                else [
                    [phase.value, state.completed_durations[phase]]
                    for phase in ScanPhase
                    if phase in state.completed_durations
                ]
            ),
            "worker_duration_seconds": max(0.0, monotonic() - started_at),
            # Read last, so the high-water mark covers the whole analysis. The
            # cgroup is destroyed when the container exits, so nothing outside
            # the worker can observe this after the fact.
            "peak_memory_bytes": read_cgroup_memory_peak(),
        }
    except Exception as error:  # noqa: BLE001 - worker protocol boundary
        if isinstance(error, ValidationError):
            category = "validation_error"
        elif isinstance(error, LinkerError):
            category = "linker_error"
        elif isinstance(error, ParserError):
            category = "parser_error"
        else:
            category = "internal_error"
        if isinstance(error, AEGisBaseException):
            message = error.message
            details = error.details
        else:
            message = "The isolated AEGis worker encountered an internal failure."
            details = f"{type(error).__name__}: {error}"
        response = {
            "protocol_version": response_protocol,
            "status": "failed",
            "error": {
                "category": category,
                "message": message,
                "details": details,
            },
        }
    encoded = json.dumps(
        response,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    if len(encoded) > MAX_WORKER_RESPONSE_BYTES:
        encoded = json.dumps(
            {
                "protocol_version": response_protocol,
                "status": "failed",
                "error": {
                    "category": "internal_error",
                    "message": "The isolated worker response exceeded its limit.",
                    "details": f"Limit: {MAX_WORKER_RESPONSE_BYTES} bytes.",
                },
            },
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()
    return 0
