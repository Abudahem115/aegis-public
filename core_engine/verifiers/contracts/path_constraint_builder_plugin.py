"""Language-specific path-constraint builder contract."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

from ...parsers import LanguageId

if TYPE_CHECKING:
    from ...parsers import ProjectModule
    from ...validation import FileSnapshot
    from ..cfg import ModuleCFG
    from ..constraints import CandidatePathConstraint
    from ..data_flow import ModuleDataFlow
    from ..rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
    from ..taint import ModuleTaint


@runtime_checkable
class PathConstraintBuilderPlugin(Protocol):
    """Minimum language operation for candidate-local path constraints."""

    language_id: LanguageId

    def build_path_constraint(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
        graph: ModuleCFG,
        data_flow: ModuleDataFlow,
        module_taint: ModuleTaint,
        rule: TaintRuleDefinition,
        rule_result: TaintRuleResult,
        candidate: RuleCandidate,
    ) -> CandidatePathConstraint:
        """Build copied path facts without returning native syntax objects."""
        ...
