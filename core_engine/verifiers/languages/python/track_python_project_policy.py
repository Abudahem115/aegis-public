"""One isolated argument/return taint worklist for one requested policy."""

from ....parsers import CallGraph, LanguageId
from ...analyze_module_taint import analyze_module_taint
from ...analyze_project_interprocedural_taint import (
    analyze_project_interprocedural_taint,
)
from ...analyze_project_multi_hop_taint import analyze_project_multi_hop_taint
from ...bridge_interprocedural_return_taint import bridge_interprocedural_return_taint
from ...interprocedural import InterproceduralFlow
from ...interprocedural_return import ProjectReturnBindings
from ...interprocedural_taint import InterproceduralTaintModuleInput
from ...project_tracking.build_transport_taint_policy import (
    build_transport_taint_policy,
)
from ...project_tracking.policy_taint_tracking_result import PolicyTaintTrackingResult
from ...taint import TaintPolicy
from .python_interprocedural_taint_bridge_plugin import (
    PythonInterproceduralTaintBridgePlugin,
)
from .python_taint_analyzer_plugin import PythonTaintAnalyzerPlugin
from .python_tracking_module_artifacts import PythonTrackingModuleArtifacts


def track_python_project_policy(
    artifacts: tuple[PythonTrackingModuleArtifacts, ...],
    graph: CallGraph,
    flow: InterproceduralFlow,
    returns: ProjectReturnBindings,
    policy: TaintPolicy,
) -> PolicyTaintTrackingResult:
    """Preserve raw uncertainty; filter only terminal roles, not intermediate edges."""

    transport = build_transport_taint_policy(
        policy, tuple(item.source for item in artifacts), graph, flow
    )
    inputs = tuple(
        InterproceduralTaintModuleInput(
            item.source,
            item.cfg,
            item.data_flow,
            analyze_module_taint(
                item.source.snapshot,
                item.source.module,
                item.cfg,
                item.data_flow,
                LanguageId.PYTHON,
                transport,
                PythonTaintAnalyzerPlugin(),
            ),
        )
        for item in artifacts
    )
    forward = analyze_project_interprocedural_taint(
        inputs,
        graph,
        flow,
        tuple(sorted(item.binding_id for item in flow.bindings)),
        transport,
        LanguageId.PYTHON,
        PythonInterproceduralTaintBridgePlugin(),
    )
    returned = bridge_interprocedural_return_taint(
        inputs,
        graph,
        returns,
        tuple(sorted(item.binding_id for item in returns.bindings)),
        transport,
        LanguageId.PYTHON,
    )
    multi_hop = analyze_project_multi_hop_taint(
        inputs,
        forward,
        returns,
        returned,
        flow,
        {item.source.module.module_id: item.readiness for item in artifacts},
        LanguageId.PYTHON,
        transport,
    )
    return PolicyTaintTrackingResult(
        policy,
        transport,
        forward,
        returned,
        multi_hop,
        tuple(
            item
            for item in multi_hop.flows
            if item.sink_target_path in policy.sink_call_targets
        ),
    )
