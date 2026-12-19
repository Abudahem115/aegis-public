"""Python CWE-772 implementation of the neutralization analyzer contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...neutralization import (
    CandidateAnalysisContext,
    NeutralizationEvaluation,
    ResourceLifetimeContext,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...taint import ModuleTaint


class PythonResourceNeutralizationAnalyzerPlugin:
    """Analyze whether a bound resource is released in its own function."""

    language_id = LanguageId.PYTHON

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
        """Delegate to the bounded Python resource-lifetime profile."""

        if not isinstance(context, ResourceLifetimeContext):
            raise TypeError("Resource analysis requires ResourceLifetimeContext")
        from .build_python_candidate_resource_neutralization import (
            build_python_candidate_resource_neutralization,
        )

        return build_python_candidate_resource_neutralization(
            snapshot,
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            candidate,
            context,
        )
