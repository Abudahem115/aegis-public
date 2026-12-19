"""Explicit precomputed module facts consumed by the security bridge."""

from dataclasses import dataclass

from ..cfg import ModuleCFG
from ..data_flow import ModuleDataFlow
from ..interprocedural import InterproceduralModuleInput
from ..taint import ModuleTaint


@dataclass(frozen=True, slots=True)
class InterproceduralTaintModuleInput:
    """Pair one exact module with reusable CFG, Data Flow, and local Taint."""

    module_input: InterproceduralModuleInput
    cfg: ModuleCFG
    data_flow: ModuleDataFlow
    taint: ModuleTaint
