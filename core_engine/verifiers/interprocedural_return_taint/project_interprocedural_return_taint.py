"""Top-level immutable result for interprocedural return taint bridge."""

from dataclasses import dataclass

from .interprocedural_return_taint_completeness import (
    InterproceduralReturnTaintCompleteness,
)
from .interprocedural_return_taint_flow import InterproceduralReturnTaintFlow
from .interprocedural_return_taint_seed import InterproceduralReturnTaintSeed
from .interprocedural_return_taint_uncertainty import (
    InterproceduralReturnTaintUncertainty,
)


@dataclass(frozen=True, slots=True)
class ProjectInterproceduralReturnTaint:
    """Project-wide return taint evaluation result."""

    schema_version: str
    result_id: str
    call_graph_digest: str
    policy_digest: str
    seeds: tuple[InterproceduralReturnTaintSeed, ...]
    flows: tuple[InterproceduralReturnTaintFlow, ...]
    uncertainties: tuple[InterproceduralReturnTaintUncertainty, ...]
    completeness: InterproceduralReturnTaintCompleteness
