"""General fail-closed neutralization-analysis orchestration."""

from ..exceptions import AEGisBaseException, VerifierContractError, VerifierError
from ..parsers import LanguageId, ProjectModule
from ..parsers.file_snapshot_contract_error import file_snapshot_contract_error
from ..validation import FileSnapshot
from .cfg import ModuleCFG, validate_module_cfg
from .contracts import NeutralizationAnalyzerPlugin
from .data_flow import ModuleDataFlow, validate_module_data_flow
from .neutralization import (
    CandidateAnalysisContext,
    NeutralizationEvaluation,
    validate_analysis_context,
    validate_neutralization_evaluation,
)
from .rules import (
    RuleCandidate,
    TaintRuleDefinition,
    TaintRuleResult,
    validate_taint_rule_definition,
    validate_taint_rule_result,
)
from .taint import ModuleTaint, validate_module_taint


def analyze_candidate_neutralization(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: CandidateAnalysisContext,
    language_id: LanguageId,
    plugin: NeutralizationAnalyzerPlugin,
) -> NeutralizationEvaluation:
    """Validate all provenance and delegate only language-specific semantics."""

    snapshot_error = file_snapshot_contract_error(snapshot)
    if snapshot_error is not None:
        raise VerifierContractError(
            "Neutralization received an invalid immutable snapshot.",
            snapshot_error,
        )
    if not isinstance(module, ProjectModule):
        raise VerifierContractError("Neutralization received an invalid module.")
    if not isinstance(language_id, LanguageId):
        raise TypeError("language_id must be a LanguageId")
    validate_module_cfg(graph)
    validate_module_data_flow(data_flow, graph)
    validate_taint_rule_definition(rule)
    validate_module_taint(
        module_taint,
        module,
        graph,
        data_flow,
        rule.taint_policy,
    )
    validate_taint_rule_result(rule_result, module_taint, rule)
    validate_analysis_context(context)
    if (
        not isinstance(candidate, RuleCandidate)
        or candidate not in rule_result.candidates
    ):
        raise VerifierContractError(
            "Neutralization candidate is not owned by the validated rule result."
        )
    if (
        graph.language_id is not language_id
        or data_flow.language_id is not language_id
        or module_taint.language_id is not language_id
        or rule_result.language_id is not language_id
        or rule.language_id is not language_id
    ):
        raise VerifierContractError(
            "Neutralization inputs do not share the selected language."
        )
    try:
        plugin_language_id = plugin.language_id
        analyzer = plugin.analyze_neutralization
    except Exception as error:
        raise VerifierContractError(
            "Neutralization analyzer contract could not be read.",
            f"{type(error).__name__}: {error}",
        ) from error
    if not callable(analyzer):
        raise VerifierContractError(
            "Neutralization analyzer does not implement the required contract."
        )
    if plugin_language_id is not language_id:
        raise VerifierContractError(
            "Neutralization analyzer language does not match the selection."
        )
    try:
        evaluation = analyzer(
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
    except AEGisBaseException:
        raise
    except Exception as error:
        raise VerifierError(
            "Language neutralization analyzer failed unexpectedly.",
            f"{type(error).__name__}: {error}",
        ) from error
    validate_neutralization_evaluation(
        evaluation,
        module,
        graph,
        data_flow,
        module_taint,
        rule,
        rule_result,
        candidate,
        context,
    )
    return evaluation
