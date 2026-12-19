"""General fail-closed candidate path-constraint orchestration."""

from ..exceptions import AEGisBaseException, VerifierContractError, VerifierError
from ..parsers import LanguageId, ProjectModule
from ..parsers.file_snapshot_contract_error import file_snapshot_contract_error
from ..validation import FileSnapshot
from .cfg import ModuleCFG, validate_module_cfg
from .constraints import CandidatePathConstraint, validate_candidate_path_constraint
from .contracts import PathConstraintBuilderPlugin
from .data_flow import ModuleDataFlow, validate_module_data_flow
from .rules import (
    RuleCandidate,
    TaintRuleDefinition,
    TaintRuleResult,
    validate_taint_rule_definition,
    validate_taint_rule_result,
)
from .taint import ModuleTaint, validate_module_taint


def build_candidate_path_constraint(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    language_id: LanguageId,
    plugin: PathConstraintBuilderPlugin,
) -> CandidatePathConstraint:
    """Validate every upstream boundary and delegate language semantics."""

    snapshot_error = file_snapshot_contract_error(snapshot)
    if snapshot_error is not None:
        raise VerifierContractError(
            "Path constraint received an invalid immutable snapshot.",
            snapshot_error,
        )
    if not isinstance(module, ProjectModule):
        raise VerifierContractError("Path constraint received an invalid module.")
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
    if (
        not isinstance(candidate, RuleCandidate)
        or candidate not in rule_result.candidates
    ):
        raise VerifierContractError(
            "Path constraint candidate is not owned by the validated rule result."
        )
    if (
        graph.language_id is not language_id
        or data_flow.language_id is not language_id
        or module_taint.language_id is not language_id
        or rule_result.language_id is not language_id
        or rule.language_id is not language_id
    ):
        raise VerifierContractError(
            "Path constraint inputs do not share the selected language."
        )
    if not isinstance(plugin, PathConstraintBuilderPlugin) and not (
        getattr(plugin, "language_id", None) is language_id
        and callable(getattr(plugin, "build_path_constraint", None))
    ):
        raise VerifierContractError(
            "Path constraint builder does not implement the required contract."
        )
    try:
        plugin_language_id = plugin.language_id
    except Exception as error:
        raise VerifierContractError(
            "Path constraint builder language identity could not be read.",
            f"{type(error).__name__}: {error}",
        ) from error
    if plugin_language_id is not language_id:
        raise VerifierContractError(
            "Path constraint builder language does not match the selection."
        )
    try:
        constraint = plugin.build_path_constraint(
            snapshot,
            module,
            graph,
            data_flow,
            module_taint,
            rule,
            rule_result,
            candidate,
        )
    except AEGisBaseException:
        raise
    except Exception as error:
        raise VerifierError(
            "Language path constraint builder failed unexpectedly.",
            f"{type(error).__name__}: {error}",
        ) from error
    validate_candidate_path_constraint(
        constraint,
        graph,
        data_flow,
        rule_result,
        candidate,
    )
    return constraint
