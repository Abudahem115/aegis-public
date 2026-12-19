"""Python CWE-330 implementation of the neutralization analyzer contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...neutralization import (
    CandidateAnalysisContext,
    NeutralizationEvaluation,
    RandomnessQualityContext,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...taint import ModuleTaint


class PythonWeakRandomNeutralizationAnalyzerPlugin:
    """Analyze the absence of modeled neutralization for a stored random."""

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
        """Delegate to the bounded Python randomness-quality profile."""

        if not isinstance(context, RandomnessQualityContext):
            raise TypeError("Randomness analysis requires RandomnessQualityContext")
        from .build_python_candidate_weak_random_neutralization import (
            build_python_candidate_weak_random_neutralization,
        )

        return build_python_candidate_weak_random_neutralization(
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
