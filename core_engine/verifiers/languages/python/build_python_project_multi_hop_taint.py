"""Build bounded multi-hop interprocedural taint results for Python projects."""

from ...interprocedural import InterproceduralFlow
from ...interprocedural_multihop import ProjectMultiHopTaint
from ...interprocedural_return import ProjectReturnBindings
from ...interprocedural_return_taint import ProjectInterproceduralReturnTaint
from ...interprocedural_taint import (
    InterproceduralTaintModuleInput,
    ProjectInterproceduralTaint,
)
from ...semantic_readiness import ModuleSemanticReadiness
from ...taint import TaintPolicy
from .python_multi_hop_engine import PythonMultiHopEngine


def build_python_project_multi_hop_taint(
    inputs: tuple[InterproceduralTaintModuleInput, ...],
    caller_taint: ProjectInterproceduralTaint,
    return_bindings: ProjectReturnBindings,
    return_taint: ProjectInterproceduralReturnTaint,
    interprocedural_flows: InterproceduralFlow,
    readiness_map: dict[str, ModuleSemanticReadiness],
    policy: TaintPolicy,
) -> ProjectMultiHopTaint:
    """Execute bounded multi-hop interprocedural analysis on Python projects."""

    engine = PythonMultiHopEngine(
        inputs=inputs,
        caller_taint=caller_taint,
        return_bindings=return_bindings,
        return_taint=return_taint,
        interprocedural_flows=interprocedural_flows,
        readiness_map=readiness_map,
        policy=policy,
    )
    return engine.run()
