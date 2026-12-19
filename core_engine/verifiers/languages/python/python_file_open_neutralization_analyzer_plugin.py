"""Python CWE-22 implementation of the neutralization analyzer contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...neutralization import (
    CandidateAnalysisContext,
    FilesystemPathContext,
    NeutralizationEvaluation,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...taint import ModuleTaint


class PythonFileOpenNeutralizationAnalyzerPlugin:
    """Analyze the absence of modeled neutralization for filesystem paths."""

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
        """Delegate to the bounded Python filesystem-path profile."""

        if not isinstance(context, FilesystemPathContext):
            raise TypeError("Path analysis requires FilesystemPathContext")
        from .build_python_candidate_file_open_neutralization import (
            build_python_candidate_file_open_neutralization,
        )

        return build_python_candidate_file_open_neutralization(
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
