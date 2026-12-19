"""Re-derive Python project tracking evidence before accepting a result."""

from operator import attrgetter

from ....parsers import CallGraph, LanguageId
from ...interprocedural import InterproceduralFlow, InterproceduralModuleInput
from ...map_project_return_bindings import map_project_return_bindings
from ...project_tracking.project_taint_tracking_result import ProjectTaintTrackingResult
from ...project_tracking.validate_project_taint_tracking_result import (
    validate_project_taint_tracking_result,
)
from ...taint import TaintPolicy
from .build_python_tracking_module_artifacts import (
    build_python_tracking_module_artifacts,
)
from .track_python_project_policy import track_python_project_policy


def validate_python_project_taint_tracking_result(
    result: ProjectTaintTrackingResult,
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
    flow: InterproceduralFlow,
    requested_policies: tuple[TaintPolicy, ...],
) -> None:
    """Reject retained-evidence deletion by independently replaying the analysis."""

    ordered_inputs = tuple(sorted(inputs, key=attrgetter("module.module_id")))
    returns = map_project_return_bindings(ordered_inputs, graph, LanguageId.PYTHON)
    artifacts = tuple(
        build_python_tracking_module_artifacts(item) for item in ordered_inputs
    )
    expected_policies = tuple(
        track_python_project_policy(artifacts, graph, flow, returns, policy)
        for policy in sorted(requested_policies, key=attrgetter("policy_id"))
    )
    validate_project_taint_tracking_result(
        result,
        ordered_inputs,
        graph,
        flow,
        requested_policies,
        expected_policies,
    )
