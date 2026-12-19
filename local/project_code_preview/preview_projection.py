"""Validate the exhaustive observable projection, not untransmitted source facts."""

from typing import Any

from core_engine.verifiers.neutralization.python_code_execution_context import (
    python_code_execution_context,
)
from core_engine.verifiers.project_code_execution.project_code_path_constants import (
    MAX_PROJECT_CODE_PATH_ASSESSMENTS,
)
from core_engine.verifiers.project_code_violation.constants import (
    PROJECT_CODE_VERIFICATION_SCHEMA,
    PROJECT_CODE_VIOLATION_ASSUMPTIONS,
    PROJECT_CODE_VIOLATION_LIMITATIONS,
    PROJECT_CODE_VIOLATION_POLICY,
)
from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .constants import PROJECT_CODE_PREVIEW_SCHEMA
from .preview_digest import preview_digest
from .preview_integer import preview_integer
from .preview_list import preview_list
from .preview_object import preview_object
from .preview_record import preview_record


def preview_projection(value: object) -> dict[str, Any]:
    projection = preview_object(
        value,
        {
            "schema_version",
            "result_schema_version",
            "result_id",
            "policy",
            "context",
            "completeness",
            "source_control_evidence_id",
            "assumptions",
            "limitations",
            "record_count",
            "records_truncated",
            "records",
            "finding_count",
            "findings",
            "projection",
        },
    )
    policy = PROJECT_CODE_VIOLATION_POLICY
    context = python_code_execution_context()
    received_policy = preview_object(
        projection["policy"],
        {"id", "version", "cwe_id", "statement", "development_only"},
    )
    received_context = preview_object(
        projection["context"], {"id", "version", "runtime_profile"}
    )
    if (
        projection["schema_version"] != PROJECT_CODE_PREVIEW_SCHEMA
        or projection["result_schema_version"] != PROJECT_CODE_VERIFICATION_SCHEMA
        or projection["completeness"] != "partial"
        or projection["records_truncated"] is not False
        or projection["projection"]
        != "diagnostic_coordinates_and_solver_decisions_not_full_engine_evidence"
        or received_policy
        != {
            "id": policy.policy_id,
            "version": policy.policy_version,
            "cwe_id": policy.cwe_id,
            "statement": policy.statement,
            "development_only": True,
        }
        or received_policy["development_only"] is not True
        or received_context
        != {
            "id": context.context_id,
            "version": context.context_version,
            "runtime_profile": context.runtime_profile,
        }
        or projection["assumptions"] != list(PROJECT_CODE_VIOLATION_ASSUMPTIONS)
        or projection["limitations"] != list(PROJECT_CODE_VIOLATION_LIMITATIONS)
    ):
        raise SandboxExecutionError(
            "Project-code preview policy, context, or conditional scope is invalid."
        )
    preview_digest(projection["result_id"])
    preview_digest(projection["source_control_evidence_id"])
    records = preview_list(projection["records"], MAX_PROJECT_CODE_PATH_ASSESSMENTS)
    findings = preview_list(projection["findings"], MAX_PROJECT_CODE_PATH_ASSESSMENTS)
    if preview_integer(
        projection["record_count"], MAX_PROJECT_CODE_PATH_ASSESSMENTS
    ) != len(records) or preview_integer(
        projection["finding_count"], MAX_PROJECT_CODE_PATH_ASSESSMENTS
    ) != len(findings):
        raise SandboxExecutionError(
            "Project-code preview inventory counts are inconsistent."
        )
    sat: dict[str, dict[str, Any]] = {}
    flow_ids: set[str] = set()
    evaluation_ids: set[str] = set()
    hashes_by_path: dict[str, str] = {}
    for value in records:
        record = preview_record(value)
        flow_id = record["flow_id"]
        if flow_id in flow_ids:
            raise SandboxExecutionError("Project-code preview repeated a flow record.")
        flow_ids.add(flow_id)
        for name in ("path_evaluation", "violation_evaluation"):
            identifier = record[name]["constraint_id"]
            if identifier in evaluation_ids:
                raise SandboxExecutionError(
                    "Project-code preview repeated a constraint identity."
                )
            evaluation_ids.add(identifier)
        for name in ("source", "sink"):
            endpoint = record[name]
            previous = hashes_by_path.setdefault(
                endpoint["path"], endpoint["source_sha256"]
            )
            if previous != endpoint["source_sha256"]:
                raise SandboxExecutionError(
                    "Project-code preview source hashes disagree for one path."
                )
        if record["violation_evaluation"]["solver_result"] == "sat":
            sat[flow_id] = record
    finding_ids: set[str] = set()
    finding_flows: set[str] = set()
    for value in findings:
        finding = preview_object(
            value, {"finding_id", "flow_id", "constraint_id", "upstream_completeness"}
        )
        for name in ("finding_id", "flow_id", "constraint_id"):
            preview_digest(finding[name])
        flow_id = finding["flow_id"]
        if (
            finding["finding_id"] in finding_ids
            or flow_id in finding_flows
            or flow_id not in sat
        ):
            raise SandboxExecutionError(
                "Project-code preview finding inventory does not match violation SAT."
            )
        record = sat[flow_id]
        if (
            finding["constraint_id"] != record["violation_evaluation"]["constraint_id"]
            or finding["upstream_completeness"] != record["upstream_completeness"]
        ):
            raise SandboxExecutionError(
                "Project-code preview finding lost its retained record provenance."
            )
        finding_ids.add(finding["finding_id"])
        finding_flows.add(flow_id)
    if finding_flows != set(sat):
        raise SandboxExecutionError(
            "Project-code preview omitted a violation SAT finding."
        )
    return projection
