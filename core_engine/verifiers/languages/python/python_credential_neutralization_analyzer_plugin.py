"""Python CWE-259 implementation of the neutralization analyzer contract."""

from ....parsers import LanguageId, ProjectModule
from ....validation import FileSnapshot
from ...cfg import ModuleCFG
from ...data_flow import ModuleDataFlow
from ...neutralization import (
    CandidateAnalysisContext,
    CredentialMaterialContext,
    NeutralizationEvaluation,
)
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...taint import ModuleTaint


class PythonCredentialNeutralizationAnalyzerPlugin:
    """Analyze the absence of modeled protection for a constant credential."""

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
        """Delegate to the bounded Python credential-provenance profile."""

        if not isinstance(context, CredentialMaterialContext):
            raise TypeError("Credential analysis requires CredentialMaterialContext")
        from .build_python_candidate_credential_neutralization import (
            build_python_candidate_credential_neutralization,
        )

        return build_python_candidate_credential_neutralization(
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
