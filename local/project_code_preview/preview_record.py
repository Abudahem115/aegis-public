"""Check each retained path and violation decision without promoting path SAT."""

from typing import Any

from core_engine.verifiers.project_code_execution.project_code_path_constants import (
    PROJECT_CODE_PATH_PROFILE,
)
from core_engine.verifiers.project_code_violation.constants import (
    PROJECT_CODE_VIOLATION_PROFILE,
)
from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .preview_digest import preview_digest
from .preview_evaluation import preview_evaluation
from .preview_list import preview_list
from .preview_object import preview_object
from .preview_record_coordinates import preview_record_coordinates
from .preview_text import preview_text
from .preview_witness import preview_witness


def preview_record(value: object) -> dict[str, Any]:
    record = preview_object(
        value,
        {
            "flow_id",
            "source",
            "sink",
            "call_chain",
            "upstream_completeness",
            "identity_status",
            "code_control_status",
            "path_evaluation",
            "violation_evaluation",
            "proof_basis",
            "unsupported_reasons",
            "syntax_witness",
            "intrinsic_uncertainty_reasons",
            "semantic_uncertainty_reasons",
        },
    )
    preview_digest(record["flow_id"])
    for name in ("intrinsic_uncertainty_reasons", "semantic_uncertainty_reasons"):
        for reason in preview_list(record[name], 256):
            preview_text(reason, 256)
        if record[name] and record["upstream_completeness"] != "PARTIAL":
            raise SandboxExecutionError(
                "Preview cannot clear retained upstream uncertainty."
            )
    if record["upstream_completeness"] not in ("COMPLETE", "PARTIAL") or record[
        "identity_status"
    ] not in ("IDENTITY_BOUND", "UNKNOWN", "NOT_CODE_ARGUMENT"):
        raise SandboxExecutionError(
            "Project-code preview identity/completeness is invalid."
        )
    path = preview_evaluation(
        record["path_evaluation"],
        "candidate_path_feasibility",
        PROJECT_CODE_PATH_PROFILE,
    )
    violation = preview_evaluation(
        record["violation_evaluation"],
        "candidate_rule_violation",
        PROJECT_CODE_VIOLATION_PROFILE,
    )
    if (
        path["constraint_id"] == violation["constraint_id"]
        or path["formula_sha256"] == violation["formula_sha256"]
    ):
        raise SandboxExecutionError(
            "Preview path and violation identities must be distinct."
        )
    for key in (
        "solver_name",
        "solver_version",
        "solver_timeout_ms",
        "solver_resource_limit",
    ):
        if path[key] != violation[key]:
            raise SandboxExecutionError(
                "Preview solver budgets and provenance disagree."
            )
    preview_record_coordinates(record)
    reasons = preview_list(record["unsupported_reasons"], 1)
    basis = record["proof_basis"]
    if basis == "witness_conjunction":
        if (
            record["code_control_status"] != "SYNTAX_WITNESS"
            or path["solver_result"] != "sat"
            or reasons
        ):
            raise SandboxExecutionError(
                "A witness conjunction requires a supported SAT prefix."
            )
        preview_witness(record["syntax_witness"])
        if (
            violation["solver_result"] == "unknown"
            and violation["reason"] != "solver_returned_unknown"
        ):
            raise SandboxExecutionError(
                "An encoded preview must retain native UNKNOWN honestly."
            )
    elif basis == "necessary_prefix_refutation":
        if (
            record["code_control_status"] != "TRACE_UNREACHABLE"
            or path["solver_result"] != "unsat"
            or violation["solver_result"] not in ("unsat", "unknown")
            or record["syntax_witness"] is not None
            or reasons
            or (
                violation["solver_result"] == "unknown"
                and violation["reason"] != "solver_returned_unknown"
            )
        ):
            raise SandboxExecutionError(
                "A prefix refutation cannot establish a preview Finding."
            )
    elif basis == "unencoded":
        allowed = (
            "path_feasibility_unknown",
            "default_single_operand_sink_context_not_proven",
            "positive_literal_restriction_not_classified",
            "code_control_exclusion_budget_exceeded",
        )
        if (
            record["code_control_status"] != "UNKNOWN"
            or record["syntax_witness"] is not None
            or violation["solver_result"] != "unknown"
            or len(reasons) != 1
            or reasons[0] not in allowed
            or violation["reason"] != "violation_not_encoded:" + reasons[0]
            or (path["solver_result"] == "unknown")
            != (reasons[0] == "path_feasibility_unknown")
            or path["solver_result"] == "unsat"
        ):
            raise SandboxExecutionError(
                "Unencoded preview evidence must remain UNKNOWN."
            )
    else:
        raise SandboxExecutionError("Project-code preview proof basis is invalid.")
    return record
