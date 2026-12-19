"""Python CWE-457 implementation of the neutralization analyzer contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...neutralization import (
    CandidateAnalysisContext,
    NeutralizationEvaluation,
    VariableBindingContext,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...taint import ModuleTaint


class PythonBindingNeutralizationAnalyzerPlugin:
    """Analyze whether every modeled path binds a name before it is read."""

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
        """Delegate to the bounded Python variable-binding profile."""

        if not isinstance(context, VariableBindingContext):
            raise TypeError("Binding analysis requires VariableBindingContext")
        from .build_python_candidate_binding_neutralization import (
            build_python_candidate_binding_neutralization,
        )

        return build_python_candidate_binding_neutralization(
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
