"""Immutable candidate-local path-feasibility constraint."""

from dataclasses import dataclass

from ..contracts import ConstraintKind
from .constraint_path import ConstraintPath
from .path_predicate import PathPredicate


@dataclass(frozen=True, slots=True)
class CandidatePathConstraint:
    """Bind a bounded Boolean path formula to exact upstream provenance."""

    constraint_schema_version: str
    constraint_id: str
    constraint_kind: ConstraintKind
    encoding_profile: str
    rule_id: str
    rule_version: str
    candidate_id: str
    module_id: str
    function_definition_id: str
    source_sha256: str
    cfg_schema_version: str
    data_flow_schema_version: str
    taint_schema_version: str
    rule_result_schema_version: str
    sink_cfg_node_id: str
    predicates: tuple[PathPredicate, ...]
    paths: tuple[ConstraintPath, ...]
    # False when a back edge was skipped during discovery: the formula is a
    # real under-approximation of feasibility rather than the whole of it. A
    # satisfiable path is still a feasible path, so SAT means what it always
    # meant. UNSAT does not: it means "no *simple* path is satisfiable", and a
    # consumer that treats it as "infeasible" would be clearing a program on a
    # question it never asked.
    exhaustive_paths: bool
    unsupported_reasons: tuple[str, ...]
    limitations: tuple[str, ...]
