"""Immutable interprocedural candidate-local path-feasibility constraint."""

from dataclasses import dataclass

from ..constraints import ConstraintPath, PathPredicate
from ..contracts import ConstraintKind


@dataclass(frozen=True, slots=True)
class InterproceduralCandidatePathConstraint:
    """Bind a bounded terminal-function Boolean path formula to exact provenance."""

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
    rule_result_schema_version: str
    sink_cfg_node_id: str
    predicates: tuple[PathPredicate, ...]
    paths: tuple[ConstraintPath, ...]
    unsupported_reasons: tuple[str, ...]
    limitations: tuple[str, ...]
