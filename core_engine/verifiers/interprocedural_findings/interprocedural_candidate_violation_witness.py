"""Immutable canonical witness for one satisfiable interprocedural violation constraint."""

from dataclasses import dataclass

from ..cfg import CFGEdgeKind
from ..constraints import PathLiteral


@dataclass(frozen=True, slots=True)
class InterproceduralCandidateViolationWitness:
    """Copy one deterministic terminal-function satisfying path, no native solver values."""

    witness_schema_version: str
    witness_id: str
    constraint_id: str
    formula_sha256: str
    evaluation_sha256: str
    candidate_id: str
    module_id: str
    function_definition_id: str
    source_sha256: str
    path_id: str
    cfg_node_ids: tuple[str, ...]
    edge_kinds: tuple[CFGEdgeKind, ...]
    literals: tuple[PathLiteral, ...]
    limitations: tuple[str, ...]
