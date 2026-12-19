"""Retain the distinction between a path decision and a policy decision."""

from importlib.metadata import version
from typing import Any

from core_engine.verifiers.contracts.solver_limits_constants import (
    MAX_SOLVER_RESOURCE_LIMIT,
    MAX_SOLVER_TIMEOUT_MS,
)
from local.benchmark.constants import MAX_EVIDENCE_STRING_CHARS
from local.benchmark.redact_filesystem_paths import redact_filesystem_paths
from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .preview_digest import preview_digest
from .preview_integer import preview_integer
from .preview_object import preview_object
from .preview_text import preview_text


def preview_evaluation(value: object, kind: str, profile: str) -> dict[str, Any]:
    evaluation = preview_object(
        value,
        {
            "constraint_id",
            "constraint_kind",
            "encoding_profile",
            "solver_name",
            "solver_version",
            "solver_timeout_ms",
            "solver_resource_limit",
            "solver_result",
            "formula_sha256",
            "reason",
        },
    )
    preview_digest(evaluation["constraint_id"])
    preview_digest(evaluation["formula_sha256"])
    if (
        evaluation["constraint_kind"] != kind
        or evaluation["encoding_profile"] != profile
        or evaluation["solver_name"] != "z3"
        or evaluation["solver_version"] != version("z3-solver")
        or evaluation["solver_result"] not in ("sat", "unsat", "unknown")
    ):
        raise SandboxExecutionError(
            "Project-code preview solver provenance is invalid."
        )
    preview_integer(evaluation["solver_timeout_ms"], MAX_SOLVER_TIMEOUT_MS, 1)
    preview_integer(evaluation["solver_resource_limit"], MAX_SOLVER_RESOURCE_LIMIT, 1)
    reason = evaluation["reason"]
    if evaluation["solver_result"] == "unknown":
        text = preview_text(reason, MAX_EVIDENCE_STRING_CHARS + len("...[truncated]"))
        prefix = (
            "constraint_not_encoded:"
            if kind == "candidate_path_feasibility"
            else "violation_not_encoded:"
        )
        if (
            text != "solver_returned_unknown" and not text.startswith(prefix)
        ) or redact_filesystem_paths(text) != text:
            raise SandboxExecutionError(
                "Project-code preview UNKNOWN reason is invalid."
            )
    elif reason is not None:
        raise SandboxExecutionError(
            "A decided preview constraint cannot carry an UNKNOWN reason."
        )
    return evaluation
