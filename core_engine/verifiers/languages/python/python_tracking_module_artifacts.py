"""Per-module immutable facts shared across policy-isolated tracking runs."""

from dataclasses import dataclass

from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...interprocedural import InterproceduralModuleInput
from ...semantic_readiness import ModuleSemanticReadiness


@dataclass(frozen=True, slots=True)
class PythonTrackingModuleArtifacts:
    """No live Tree-sitter objects or mutable analysis state escape this record."""

    source: InterproceduralModuleInput
    cfg: ModuleCFG
    data_flow: ModuleDataFlow
    readiness: ModuleSemanticReadiness
