"""Python CWE-125 implementation of the neutralization analyzer contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...neutralization import (
    CandidateAnalysisContext,
    NeutralizationEvaluation,
    SequenceBoundsContext,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...taint import ModuleTaint


class PythonSequenceNeutralizationAnalyzerPlugin:
    """Analyze whether an out-of-range index read has any neutralizer."""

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
        """Delegate to the bounded Python sequence-bounds profile."""

        if not isinstance(context, SequenceBoundsContext):
            raise TypeError("Sequence analysis requires SequenceBoundsContext")
        from .build_python_candidate_sequence_neutralization import (
            build_python_candidate_sequence_neutralization,
        )

        return build_python_candidate_sequence_neutralization(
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
