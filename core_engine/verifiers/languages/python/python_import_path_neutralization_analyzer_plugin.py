"""Python CWE-427 implementation of the neutralization analyzer contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...neutralization import (
    CandidateAnalysisContext,
    ImportSearchPathContext,
    NeutralizationEvaluation,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...taint import ModuleTaint


class PythonImportPathNeutralizationAnalyzerPlugin:
    """Analyze the absence of modeled neutralization for a search-path entry."""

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
        """Delegate to the bounded Python import search-path profile."""

        if not isinstance(context, ImportSearchPathContext):
            raise TypeError("Search-path analysis requires ImportSearchPathContext")
        from .build_python_candidate_import_path_neutralization import (
            build_python_candidate_import_path_neutralization,
        )

        return build_python_candidate_import_path_neutralization(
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
