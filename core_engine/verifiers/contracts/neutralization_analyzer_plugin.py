"""Language-specific context-bound neutralization analyzer contract."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

from ...parsers import LanguageId

if TYPE_CHECKING:
    from ...parsers import ProjectModule
    from ...validation import FileSnapshot
    from ..cfg import ModuleCFG
    from ..data_flow import ModuleDataFlow
    from ..neutralization import CandidateAnalysisContext, NeutralizationEvaluation
    from ..rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
    from ..taint import ModuleTaint


@runtime_checkable
class NeutralizationAnalyzerPlugin(Protocol):
    """Minimum language operation for candidate-local neutralization semantics."""

    language_id: LanguageId

    def analyze_neutralization(
        self,
        snapshot: FileSnapshot,
        module: ProjectModule,
        graph: ModuleCFG,
        data_flow: ModuleDataFlow,
        module_taint: ModuleTaint,
        rule: TaintRuleDefinition,
        rule_result: TaintRuleResult,
        candidate: RuleCandidate,
        context: CandidateAnalysisContext,
    ) -> NeutralizationEvaluation:
        """Return copied context-bound facts without native syntax objects."""
        ...
