"""Development path feasibility only: not a violation, Finding, or verdict."""

from dataclasses import dataclass

from .project_prefix_frame import ProjectPrefixFrame
from .project_prefix_predicate import ProjectPrefixPredicate
from .project_prefix_substitution import ProjectPrefixSubstitution


@dataclass(frozen=True, slots=True)
class ProjectCodePathConstraint:
    schema_version: str
    encoding_profile: str
    constraint_id: str
    evidence_id: str
    flow_id: str
    source_symbol_id: str
    frames: tuple[ProjectPrefixFrame, ...]
    substitutions: tuple[ProjectPrefixSubstitution, ...]
    predicates: tuple[ProjectPrefixPredicate, ...]
    unsupported_reasons: tuple[str, ...]
    limitations: tuple[str, ...]
