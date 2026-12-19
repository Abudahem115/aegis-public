"""Python CWE-89 implementation of the neutralization analyzer contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...neutralization import (
    CandidateAnalysisContext,
    NeutralizationEvaluation,
    SqlExecutionContext,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...taint import ModuleTaint


class PythonSqlNeutralizationAnalyzerPlugin:
    """Analyze the absence of modeled neutralization for SQL statement text."""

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
        """Delegate to the bounded Python cursor-execute profile."""

        if not isinstance(context, SqlExecutionContext):
            raise TypeError("SQL analysis requires SqlExecutionContext")
        from .build_python_candidate_sql_neutralization import (
            build_python_candidate_sql_neutralization,
        )

        return build_python_candidate_sql_neutralization(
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
