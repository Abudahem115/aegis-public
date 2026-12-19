"""Replay-bound code-execution identity bridge over the development tracker."""

from dataclasses import replace
from operator import attrgetter

from ....exceptions import VerifierContractError
from ....parsers import (
    LanguageId,
    ProjectModule,
    create_language_registry,
    link_project_modules,
)
from ....parsers.languages.python import PythonLanguagePlugin
from ....validation import FileSnapshot
from ...interprocedural import InterproceduralModuleInput
from ...interprocedural_multihop import validate_project_multi_hop_taint
from ...neutralization.python_code_execution_context import (
    python_code_execution_context,
)
from ...project_code_execution.constants import (
    PROJECT_CODE_EXECUTION_EVIDENCE_SCHEMA,
    PROJECT_CODE_EXECUTION_LIMITATIONS,
)
from ...project_code_execution.project_code_execution_evidence import (
    ProjectCodeExecutionEvidence,
)
from ...project_code_execution.project_code_execution_evidence_id import (
    project_code_execution_evidence_id,
)
from ...project_tracking import ProjectTaintTrackingResult
from ...project_tracking.project_taint_tracking_result_id import (
    project_taint_tracking_result_id,
)
from ...rules.languages.python.python_cwe_94_eval_exec_rule import (
    python_cwe_94_eval_exec_rule,
)
from ...taint import TaintPolicy
from .assess_python_code_execution_flow import assess_python_code_execution_flow
from .python_code_execution_argument_spans import python_code_execution_argument_spans
from .track_python_project_taint import track_python_project_taint


def build_python_project_code_execution_evidence(
    modules: tuple[tuple[FileSnapshot, ProjectModule], ...],
    tracking: ProjectTaintTrackingResult,
    requested_policies: tuple[TaintPolicy, ...],
) -> ProjectCodeExecutionEvidence:
    """Consume exact tracking evidence; replay prevents rehashed fake provenance.

    Replay is deliberately conservative and costs a second bounded tracking run.
    It reads only snapshots, uses the same pinned grammar boundaries and never
    executes source. A future owned-session contract may safely avoid this cost.
    """

    pinned_policy = python_cwe_94_eval_exec_rule().taint_policy
    if not isinstance(tracking, ProjectTaintTrackingResult):
        raise VerifierContractError("Expected owned project tracking evidence.")
    if (
        not isinstance(requested_policies, tuple)
        or pinned_policy not in requested_policies
    ):
        raise VerifierContractError(
            "Code bridge requires the exact pinned CWE-94 policy."
        )
    replayed = track_python_project_taint(modules, requested_policies)
    if tracking != replayed or tracking.result_id != project_taint_tracking_result_id(
        tracking
    ):
        raise VerifierContractError(
            "Tracking evidence disagrees with source-bound replay."
        )
    # Dataclass equality alone equates e.g. StrEnum values with plain strings.
    # The established multihop contract enforces exact uncertainty enum types.
    for item in tracking.policies:
        validate_project_multi_hop_taint(item.multi_hop)
    selected = next(item for item in tracking.policies if item.policy == pinned_policy)
    inputs = tuple(
        sorted(
            (InterproceduralModuleInput(*pair) for pair in modules),
            key=attrgetter("module.module_id"),
        )
    )
    graph = link_project_modules(
        tuple(item.module for item in inputs),
        LanguageId.PYTHON,
        create_language_registry((PythonLanguagePlugin(),)),
    )
    arguments_by_module = {
        item.module.module_id: python_code_execution_argument_spans(
            item.snapshot,
            frozenset(
                trace.sink_span
                for trace in selected.terminal_flows
                if trace.sink_module_id == item.module.module_id
            ),
        )
        for item in inputs
    }
    result = ProjectCodeExecutionEvidence(
        PROJECT_CODE_EXECUTION_EVIDENCE_SCHEMA,
        "",
        tracking.result_id,
        pinned_policy,
        python_code_execution_context(),
        selected.multi_hop.completeness,
        selected.multi_hop.intrinsic_uncertainty_reasons,
        selected.multi_hop.semantic_uncertainty_reasons,
        tuple(
            assess_python_code_execution_flow(
                trace,
                inputs,
                graph,
                arguments_by_module[trace.sink_module_id][trace.sink_span],
            )
            for trace in selected.terminal_flows
        ),
        PROJECT_CODE_EXECUTION_LIMITATIONS,
    )
    return replace(result, evidence_id=project_code_execution_evidence_id(result))
