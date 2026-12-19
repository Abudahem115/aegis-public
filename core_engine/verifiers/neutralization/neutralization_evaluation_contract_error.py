"""Fail-closed validation for context-bound neutralization results."""

import re

from ...parsers import (
    CallExecutionKind,
    CallReference,
    ProjectModule,
    ScopeOwnershipKind,
    SourceSpan,
)
from ...parsers.languages.python.python_credential_argument_target import (
    PYTHON_CREDENTIAL_ARGUMENT_TARGET,
)
from ...parsers.languages.python.python_db_cursor_target import (
    PYTHON_DB_CURSOR_EXECUTE_TARGET,
)
from ...parsers.languages.python.python_http_response_return_target import (
    PYTHON_HTTP_RESPONSE_RETURN_TARGET,
)
from ...parsers.languages.python.python_local_read_target import (
    PYTHON_LOCAL_READ_TARGET,
)
from ...parsers.languages.python.python_module_state_store_target import (
    PYTHON_MODULE_STATE_STORE_TARGET,
)
from ...parsers.languages.python.python_resource_binding_target import (
    PYTHON_RESOURCE_BINDING_TARGET,
)
from ...parsers.languages.python.python_sequence_index_targets import (
    PYTHON_INDEXED_READ_TARGET,
)
from ...parsers.parsed_module_contract_error import parsed_module_contract_error
from ...parsers.source_span_is_within import source_span_is_within
from ..cfg import ModuleCFG
from ..cfg.module_cfg_contract_error import module_cfg_contract_error
from ..data_flow import ModuleDataFlow
from ..data_flow.module_data_flow_contract_error import (
    module_data_flow_contract_error,
)
from ..rules import (
    RuleCandidate,
    TaintRuleDefinition,
    TaintRuleResult,
)
from ..rules.languages.python.analysis_profile_constants import (
    PYTHON_CODE_EXECUTION_ANALYSIS_PROFILES,
    PYTHON_COMMAND_EXECUTION_ANALYSIS_PROFILES,
    PYTHON_CREDENTIAL_MATERIAL_ANALYSIS_PROFILES,
    PYTHON_FILE_OPEN_SINK_TARGETS,
    PYTHON_FILESYSTEM_PATH_ANALYSIS_PROFILES,
    PYTHON_HTML_ESCAPE_TARGETS,
    PYTHON_HTML_OUTPUT_ANALYSIS_PROFILES,
    PYTHON_IMPORT_PATH_SINK_ARGUMENTS,
    PYTHON_IMPORT_SEARCH_PATH_ANALYSIS_PROFILES,
    PYTHON_RANDOMNESS_QUALITY_ANALYSIS_PROFILES,
    PYTHON_RESOURCE_LIFETIME_ANALYSIS_PROFILES,
    PYTHON_SEQUENCE_BOUNDS_ANALYSIS_PROFILES,
    PYTHON_SQL_EXECUTION_ANALYSIS_PROFILES,
    PYTHON_SUBPROCESS_SHELL_ANALYSIS_PROFILES,
    PYTHON_VARIABLE_BINDING_ANALYSIS_PROFILES,
)
from ..rules.taint_rule_result_contract_error import taint_rule_result_contract_error
from ..taint import ModuleTaint
from .analysis_context_contract_error import analysis_context_contract_error
from .analysis_context_kind_for_context import analysis_context_kind_for_context
from .analysis_context_sha256 import analysis_context_sha256
from .code_execution_context import CodeExecutionContext
from .command_execution_context import CommandExecutionContext
from .constants import (
    NEUTRALIZATION_EVALUATION_SCHEMA_VERSION,
    PYTHON_CREDENTIAL_NEUTRALIZATION_LIMITATIONS,
    PYTHON_CREDENTIAL_NEUTRALIZATION_PROFILE,
    PYTHON_CREDENTIAL_NEUTRALIZATION_PROFILE_VERSION,
    PYTHON_EVAL_EXEC_NEUTRALIZATION_LIMITATIONS,
    PYTHON_EVAL_EXEC_NEUTRALIZATION_PROFILE,
    PYTHON_EVAL_EXEC_NEUTRALIZATION_PROFILE_VERSION,
    PYTHON_FILE_OPEN_NEUTRALIZATION_LIMITATIONS,
    PYTHON_FILE_OPEN_NEUTRALIZATION_PROFILE,
    PYTHON_FILE_OPEN_NEUTRALIZATION_PROFILE_VERSION,
    PYTHON_HTML_RESPONSE_NEUTRALIZATION_LIMITATIONS,
    PYTHON_HTML_RESPONSE_NEUTRALIZATION_PROFILE,
    PYTHON_HTML_RESPONSE_NEUTRALIZATION_PROFILE_VERSION,
    PYTHON_IMPORT_PATH_NEUTRALIZATION_LIMITATIONS,
    PYTHON_IMPORT_PATH_NEUTRALIZATION_PROFILE,
    PYTHON_IMPORT_PATH_NEUTRALIZATION_PROFILE_VERSION,
    PYTHON_OS_SYSTEM_NEUTRALIZATION_LIMITATIONS,
    PYTHON_OS_SYSTEM_NEUTRALIZATION_PROFILE,
    PYTHON_OS_SYSTEM_NEUTRALIZATION_PROFILE_VERSION,
    PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_LIMITATIONS,
    PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_PROFILE,
    PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_PROFILE_VERSION,
    PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_LIMITATIONS,
    PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_PROFILE,
    PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_PROFILE_VERSION,
    PYTHON_SQL_EXECUTE_NEUTRALIZATION_LIMITATIONS,
    PYTHON_SQL_EXECUTE_NEUTRALIZATION_PROFILE,
    PYTHON_SQL_EXECUTE_NEUTRALIZATION_PROFILE_VERSION,
    PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_LIMITATIONS,
    PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_PROFILE,
    PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_PROFILE_VERSION,
    PYTHON_WEAK_RANDOM_NEUTRALIZATION_LIMITATIONS,
    PYTHON_WEAK_RANDOM_NEUTRALIZATION_PROFILE,
    PYTHON_WEAK_RANDOM_NEUTRALIZATION_PROFILE_VERSION,
)
from .credential_material_context import CredentialMaterialContext
from .filesystem_path_context import FilesystemPathContext
from .html_output_context import HtmlOutputContext
from .import_search_path_context import ImportSearchPathContext
from .limits import (
    MAX_NEUTRALIZATION_EVIDENCE,
    MAX_NEUTRALIZATION_PROTECTED_SOURCE_SPANS,
    MAX_NEUTRALIZATION_REASON_CODES,
    MAX_NEUTRALIZATION_TEXT_LENGTH,
)
from .neutralization_evaluation import NeutralizationEvaluation
from .neutralization_evaluation_id import neutralization_evaluation_id
from .neutralization_evidence import NeutralizationEvidence
from .neutralization_evidence_order_key import neutralization_evidence_order_key
from .neutralization_mechanism import NeutralizationMechanism
from .neutralization_outcome import NeutralizationOutcome
from .randomness_quality_context import RandomnessQualityContext
from .resource_lifetime_context import ResourceLifetimeContext
from .sequence_bounds_context import SequenceBoundsContext
from .shell_profile import ShellProfile
from .source_span_order_key import source_span_order_key
from .sql_execution_context import SqlExecutionContext
from .variable_binding_context import VariableBindingContext


def neutralization_evaluation_contract_error(
    evaluation: object,
    module: object,
    graph: object,
    data_flow: object,
    module_taint: object,
    rule: object,
    rule_result: object,
    candidate: object,
    context: object,
) -> str | None:
    """Return the first result, provenance, or semantic contract violation."""

    if not isinstance(evaluation, NeutralizationEvaluation):
        return f"Expected NeutralizationEvaluation, got {type(evaluation).__name__}."
    if not isinstance(module, ProjectModule):
        return f"Expected ProjectModule, got {type(module).__name__}."
    if not isinstance(graph, ModuleCFG):
        return f"Expected ModuleCFG, got {type(graph).__name__}."
    if not isinstance(data_flow, ModuleDataFlow):
        return f"Expected ModuleDataFlow, got {type(data_flow).__name__}."
    if not isinstance(module_taint, ModuleTaint):
        return f"Expected ModuleTaint, got {type(module_taint).__name__}."
    if not isinstance(rule, TaintRuleDefinition):
        return f"Expected TaintRuleDefinition, got {type(rule).__name__}."
    if not isinstance(rule_result, TaintRuleResult):
        return f"Expected TaintRuleResult, got {type(rule_result).__name__}."
    if not isinstance(candidate, RuleCandidate):
        return f"Expected RuleCandidate, got {type(candidate).__name__}."
    if not isinstance(
        context,
        (
            CommandExecutionContext,
            CodeExecutionContext,
            SqlExecutionContext,
            FilesystemPathContext,
            RandomnessQualityContext,
            HtmlOutputContext,
            ImportSearchPathContext,
            CredentialMaterialContext,
            ResourceLifetimeContext,
            VariableBindingContext,
            SequenceBoundsContext,
        ),
    ):
        return f"Expected a supported analysis context, got {type(context).__name__}."
    context_error = analysis_context_contract_error(context)
    if context_error is not None:
        return f"Supplied analysis context is invalid: {context_error}"
    graph_error = module_cfg_contract_error(graph)
    if graph_error is not None:
        return f"Supplied ModuleCFG is invalid: {graph_error}"
    data_flow_error = module_data_flow_contract_error(data_flow, graph)
    if data_flow_error is not None:
        return f"Supplied ModuleDataFlow is invalid: {data_flow_error}"
    rule_result_error = taint_rule_result_contract_error(
        rule_result,
        module_taint,
        rule,
    )
    if rule_result_error is not None:
        return f"Supplied rule result is invalid: {rule_result_error}"
    parsed_error = parsed_module_contract_error(
        module.parsed_module,
        rule.language_id,
        expected_path=graph.path,
        expected_sha256=graph.source_sha256,
    )
    if parsed_error is not None:
        return f"Supplied ProjectModule is invalid: {parsed_error}"
    function_graphs = tuple(
        value
        for value in graph.functions
        if value.definition_id == candidate.function_definition_id
    )
    function_flows = tuple(
        value
        for value in data_flow.functions
        if value.definition_id == candidate.function_definition_id
    )
    if len(function_graphs) != 1 or len(function_flows) != 1:
        return "Candidate function must exist exactly once upstream."
    function_span = function_graphs[0].span
    command_profile = isinstance(context, CommandExecutionContext) and (
        rule.analysis_profile_id,
        rule.analysis_profile_version,
    ) in (
        PYTHON_COMMAND_EXECUTION_ANALYSIS_PROFILES
        | PYTHON_SUBPROCESS_SHELL_ANALYSIS_PROFILES
    )
    code_profile = isinstance(context, CodeExecutionContext) and (
        rule.analysis_profile_id,
        rule.analysis_profile_version,
    ) in PYTHON_CODE_EXECUTION_ANALYSIS_PROFILES
    sql_profile = isinstance(context, SqlExecutionContext) and (
        rule.analysis_profile_id,
        rule.analysis_profile_version,
    ) in PYTHON_SQL_EXECUTION_ANALYSIS_PROFILES
    path_profile = isinstance(context, FilesystemPathContext) and (
        rule.analysis_profile_id,
        rule.analysis_profile_version,
    ) in PYTHON_FILESYSTEM_PATH_ANALYSIS_PROFILES
    random_profile = isinstance(context, RandomnessQualityContext) and (
        rule.analysis_profile_id,
        rule.analysis_profile_version,
    ) in PYTHON_RANDOMNESS_QUALITY_ANALYSIS_PROFILES
    html_profile = isinstance(context, HtmlOutputContext) and (
        rule.analysis_profile_id,
        rule.analysis_profile_version,
    ) in PYTHON_HTML_OUTPUT_ANALYSIS_PROFILES
    search_path_profile = isinstance(context, ImportSearchPathContext) and (
        rule.analysis_profile_id,
        rule.analysis_profile_version,
    ) in PYTHON_IMPORT_SEARCH_PATH_ANALYSIS_PROFILES
    credential_profile = isinstance(context, CredentialMaterialContext) and (
        rule.analysis_profile_id,
        rule.analysis_profile_version,
    ) in PYTHON_CREDENTIAL_MATERIAL_ANALYSIS_PROFILES
    resource_profile = isinstance(context, ResourceLifetimeContext) and (
        rule.analysis_profile_id,
        rule.analysis_profile_version,
    ) in PYTHON_RESOURCE_LIFETIME_ANALYSIS_PROFILES
    binding_profile = isinstance(context, VariableBindingContext) and (
        rule.analysis_profile_id,
        rule.analysis_profile_version,
    ) in PYTHON_VARIABLE_BINDING_ANALYSIS_PROFILES
    sequence_profile = isinstance(context, SequenceBoundsContext) and (
        rule.analysis_profile_id,
        rule.analysis_profile_version,
    ) in PYTHON_SEQUENCE_BOUNDS_ANALYSIS_PROFILES
    if (
        not command_profile
        and not code_profile
        and not sql_profile
        and not path_profile
        and not random_profile
        and not html_profile
        and not search_path_profile
        and not credential_profile
        and not resource_profile
        and not binding_profile
        and not sequence_profile
    ):
        return "Rule analysis profile and supplied context are not compatible."
    # One neutralization profile per context kind, chosen by the kind rather
    # than by a rule name. A third kind is a third row here, not a special case
    # inside one of the other two.
    if command_profile:
        expected_profile_id = PYTHON_OS_SYSTEM_NEUTRALIZATION_PROFILE
        expected_profile_version = PYTHON_OS_SYSTEM_NEUTRALIZATION_PROFILE_VERSION
        expected_limitations = PYTHON_OS_SYSTEM_NEUTRALIZATION_LIMITATIONS
    elif sql_profile:
        expected_profile_id = PYTHON_SQL_EXECUTE_NEUTRALIZATION_PROFILE
        expected_profile_version = PYTHON_SQL_EXECUTE_NEUTRALIZATION_PROFILE_VERSION
        expected_limitations = PYTHON_SQL_EXECUTE_NEUTRALIZATION_LIMITATIONS
    elif path_profile:
        expected_profile_id = PYTHON_FILE_OPEN_NEUTRALIZATION_PROFILE
        expected_profile_version = PYTHON_FILE_OPEN_NEUTRALIZATION_PROFILE_VERSION
        expected_limitations = PYTHON_FILE_OPEN_NEUTRALIZATION_LIMITATIONS
    elif sequence_profile:
        expected_profile_id = PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_PROFILE
        expected_profile_version = (
            PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_PROFILE_VERSION
        )
        expected_limitations = (
            PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_LIMITATIONS
        )
    elif binding_profile:
        expected_profile_id = PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_PROFILE
        expected_profile_version = (
            PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_PROFILE_VERSION
        )
        expected_limitations = (
            PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_LIMITATIONS
        )
    elif resource_profile:
        expected_profile_id = PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_PROFILE
        expected_profile_version = (
            PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_PROFILE_VERSION
        )
        expected_limitations = (
            PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_LIMITATIONS
        )
    elif credential_profile:
        expected_profile_id = PYTHON_CREDENTIAL_NEUTRALIZATION_PROFILE
        expected_profile_version = (
            PYTHON_CREDENTIAL_NEUTRALIZATION_PROFILE_VERSION
        )
        expected_limitations = PYTHON_CREDENTIAL_NEUTRALIZATION_LIMITATIONS
    elif search_path_profile:
        expected_profile_id = PYTHON_IMPORT_PATH_NEUTRALIZATION_PROFILE
        expected_profile_version = (
            PYTHON_IMPORT_PATH_NEUTRALIZATION_PROFILE_VERSION
        )
        expected_limitations = PYTHON_IMPORT_PATH_NEUTRALIZATION_LIMITATIONS
    elif html_profile:
        expected_profile_id = PYTHON_HTML_RESPONSE_NEUTRALIZATION_PROFILE
        expected_profile_version = (
            PYTHON_HTML_RESPONSE_NEUTRALIZATION_PROFILE_VERSION
        )
        expected_limitations = PYTHON_HTML_RESPONSE_NEUTRALIZATION_LIMITATIONS
    elif random_profile:
        expected_profile_id = PYTHON_WEAK_RANDOM_NEUTRALIZATION_PROFILE
        expected_profile_version = (
            PYTHON_WEAK_RANDOM_NEUTRALIZATION_PROFILE_VERSION
        )
        expected_limitations = PYTHON_WEAK_RANDOM_NEUTRALIZATION_LIMITATIONS
    else:
        expected_profile_id = PYTHON_EVAL_EXEC_NEUTRALIZATION_PROFILE
        expected_profile_version = PYTHON_EVAL_EXEC_NEUTRALIZATION_PROFILE_VERSION
        expected_limitations = PYTHON_EVAL_EXEC_NEUTRALIZATION_LIMITATIONS
    if (
        evaluation.neutralization_schema_version
        != NEUTRALIZATION_EVALUATION_SCHEMA_VERSION
        or evaluation.profile_id != expected_profile_id
        or evaluation.profile_version != expected_profile_version
        or evaluation.evaluation_id
        != neutralization_evaluation_id(
            candidate,
            graph.source_sha256,
            context,
            expected_profile_id,
            expected_profile_version,
        )
        or evaluation.rule_id != rule.rule_id
        or evaluation.rule_version != rule.rule_version
        or evaluation.candidate_id != candidate.candidate_id
        or candidate not in rule_result.candidates
        or module.module_id != candidate.module_id
        or graph.module_id != candidate.module_id
        or data_flow.module_id != candidate.module_id
        or module_taint.module_id != candidate.module_id
        or rule_result.module_id != candidate.module_id
        or evaluation.module_id != candidate.module_id
        or evaluation.function_definition_id != candidate.function_definition_id
        or not isinstance(evaluation.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", evaluation.source_sha256) is None
        or evaluation.source_sha256 != graph.source_sha256
        or evaluation.source_sha256 != data_flow.source_sha256
        or evaluation.source_sha256 != module_taint.source_sha256
        or evaluation.source_sha256 != rule_result.source_sha256
    ):
        return "Neutralization identity, profile, or source provenance is malformed."
    if (
        evaluation.context_id != context.context_id
        or evaluation.context_version != context.context_version
        or evaluation.context_sha256 != analysis_context_sha256(context)
        or evaluation.context_kind is not analysis_context_kind_for_context(context)
        or (
            isinstance(context, CommandExecutionContext)
            and (
                not isinstance(evaluation.shell_profile, ShellProfile)
                or evaluation.shell_profile is not context.shell_profile
            )
        )
        or (
            isinstance(
                context,
                (
                    CodeExecutionContext,
                    SqlExecutionContext,
                    FilesystemPathContext,
                    RandomnessQualityContext,
                    HtmlOutputContext,
                    ImportSearchPathContext,
                    CredentialMaterialContext,
                    ResourceLifetimeContext,
                    VariableBindingContext,
                    SequenceBoundsContext,
                ),
            )
            and evaluation.shell_profile is not None
        )
    ):
        return "Neutralization analysis-context provenance is malformed."
    if (
        evaluation.sink_target_path != candidate.sink_target_path
        or evaluation.sink_argument_index != candidate.sink_argument_index
        or evaluation.sink_span != candidate.sink_span
        or not isinstance(evaluation.sink_span, SourceSpan)
        or not source_span_is_within(evaluation.sink_span, function_span)
        or not isinstance(evaluation.outcome, NeutralizationOutcome)
        or evaluation.limitations != expected_limitations
    ):
        return "Neutralization sink, outcome, or limitations are malformed."
    if (
        not isinstance(evaluation.reason_codes, tuple)
        or not evaluation.reason_codes
        or len(evaluation.reason_codes) > MAX_NEUTRALIZATION_REASON_CODES
        or any(
            not isinstance(value, str)
            or re.fullmatch(r"[a-z0-9_]+", value) is None
            or len(value) > MAX_NEUTRALIZATION_TEXT_LENGTH
            for value in evaluation.reason_codes
        )
        or evaluation.reason_codes != tuple(sorted(set(evaluation.reason_codes)))
    ):
        return "Neutralization reason codes must be bounded, unique, and ordered."
    if (
        not isinstance(evaluation.evidence, tuple)
        or len(evaluation.evidence) > MAX_NEUTRALIZATION_EVIDENCE
        or any(
            not isinstance(value, NeutralizationEvidence)
            for value in evaluation.evidence
        )
    ):
        return "Neutralization evidence must be a bounded tuple of contract values."
    if code_profile:
        if (
            rule.cwe_id != "CWE-94"
            or candidate.sink_target_path not in {("eval",), ("exec",)}
            or candidate.sink_argument_index != 0
            or evaluation.evidence
        ):
            return "Python code-execution neutralization scope is malformed."
        if evaluation.outcome is NeutralizationOutcome.NOT_PRESENT:
            if evaluation.reason_codes != ("no_recognized_code_neutralization",):
                return "Code-execution NOT_PRESENT reason is not canonical."
        elif evaluation.outcome is not NeutralizationOutcome.UNKNOWN:
            return "Code-execution profile may only return NOT_PRESENT or UNKNOWN."
        return None
    if sql_profile:
        if (
            rule.cwe_id != "CWE-89"
            or candidate.sink_target_path != PYTHON_DB_CURSOR_EXECUTE_TARGET
            or candidate.sink_argument_index != 0
            or evaluation.evidence
        ):
            return "Python SQL neutralization scope is malformed."
        if evaluation.outcome is NeutralizationOutcome.NOT_PRESENT:
            if evaluation.reason_codes != ("no_recognized_sql_neutralization",):
                return "SQL NOT_PRESENT reason is not canonical."
        elif evaluation.outcome is not NeutralizationOutcome.UNKNOWN:
            return "SQL profile may only return NOT_PRESENT or UNKNOWN."
        return None
    if path_profile:
        if (
            rule.cwe_id != "CWE-22"
            or candidate.sink_target_path not in PYTHON_FILE_OPEN_SINK_TARGETS
            or candidate.sink_argument_index != 0
            or evaluation.evidence
        ):
            return "Python filesystem-path neutralization scope is malformed."
        if evaluation.outcome is NeutralizationOutcome.NOT_PRESENT:
            if evaluation.reason_codes != ("no_recognized_path_neutralization",):
                return "Path NOT_PRESENT reason is not canonical."
        elif evaluation.outcome is not NeutralizationOutcome.UNKNOWN:
            return "Path profile may only return NOT_PRESENT or UNKNOWN."
        return None
    if sequence_profile:
        # The parser counted the list and read the index, so the range
        # question was answered before a candidate existed. Nothing is
        # modeled as neutralizing an index that names no element, so this
        # profile has exactly two outcomes it can reach.
        if (
            rule.cwe_id != "CWE-125"
            or candidate.sink_target_path != PYTHON_INDEXED_READ_TARGET
            or candidate.sink_argument_index != 0
            or evaluation.evidence
        ):
            return "Python sequence neutralization scope is malformed."
        if evaluation.outcome is NeutralizationOutcome.NOT_PRESENT:
            if evaluation.reason_codes != (
                "no_recognized_index_neutralization",
            ):
                return "Sequence NOT_PRESENT reason is not canonical."
            return None
        if evaluation.outcome is not NeutralizationOutcome.UNKNOWN:
            return "Sequence profile may only return NOT_PRESENT or UNKNOWN."
        return None
    if binding_profile:
        # Nothing a programmer wrote can clear this candidate, so the
        # profile carries no evidence at all: what decides it is a
        # property of the function's own control-flow graph, and the
        # reason code is the whole of what there is to say.
        if (
            rule.cwe_id != "CWE-457"
            or candidate.sink_target_path != PYTHON_LOCAL_READ_TARGET
            or candidate.sink_argument_index != 0
            or evaluation.evidence
        ):
            return "Python binding neutralization scope is malformed."
        if evaluation.outcome is NeutralizationOutcome.NOT_PRESENT:
            if evaluation.reason_codes != (
                "entry_unbound_definition_reaches_the_read",
            ):
                return "Binding NOT_PRESENT reason is not canonical."
            return None
        if evaluation.outcome is NeutralizationOutcome.UNKNOWN:
            return None
        if evaluation.outcome is not (
            NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT
        ):
            return "Binding profile reached an outcome it cannot claim."
        if evaluation.reason_codes != (
            "every_modeled_path_binds_the_name_first",
        ):
            return "Cleared binding reason is not canonical."
        return None
    if resource_profile:
        if (
            rule.cwe_id != "CWE-772"
            or candidate.sink_target_path != PYTHON_RESOURCE_BINDING_TARGET
            or candidate.sink_argument_index != 0
        ):
            return "Python resource neutralization scope is malformed."
        if evaluation.outcome is NeutralizationOutcome.NOT_PRESENT:
            if evaluation.evidence or evaluation.reason_codes != (
                "no_recognized_resource_release",
            ):
                return "Resource NOT_PRESENT reason is not canonical."
            return None
        if evaluation.outcome is NeutralizationOutcome.UNKNOWN:
            return None
        if evaluation.outcome is not (
            NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT
        ):
            return "Resource profile reached an outcome it cannot claim."
        if evaluation.reason_codes != (
            "resource_released_in_the_acquiring_function",
        ) or len(evaluation.evidence) != 1:
            return "Released resource evidence is not canonical."
        item = evaluation.evidence[0]
        release_calls = {
            (call.span, call.target_path)
            for call in module.parsed_module.calls
            if call.execution_kind is CallExecutionKind.RUNTIME
            and call.scope.kind is ScopeOwnershipKind.DEFINITION
            and call.scope.definition_id == candidate.function_definition_id
            and len(call.target_path or ()) == 2
            and (call.target_path or ("", ""))[1] == "close"
        }
        if (
            item.mechanism is not NeutralizationMechanism.PYTHON_RESOURCE_CLOSE
            or (item.span, item.target_path) not in release_calls
            or item.protected_source_spans != (candidate.source_span,)
        ):
            return "Resource release evidence is malformed."
        return None
    if credential_profile:
        if (
            rule.cwe_id != "CWE-259"
            or candidate.sink_target_path != PYTHON_CREDENTIAL_ARGUMENT_TARGET
            or candidate.sink_argument_index != 0
            or evaluation.evidence
        ):
            return "Python credential neutralization scope is malformed."
        if evaluation.outcome is NeutralizationOutcome.NOT_PRESENT:
            if evaluation.reason_codes != (
                "no_recognized_credential_neutralization",
            ):
                return "Credential NOT_PRESENT reason is not canonical."
        elif evaluation.outcome is not NeutralizationOutcome.UNKNOWN:
            return (
                "Credential profile may only return NOT_PRESENT or UNKNOWN."
            )
        return None
    if search_path_profile:
        expected_arguments = PYTHON_IMPORT_PATH_SINK_ARGUMENTS.get(
            candidate.sink_target_path
        )
        if (
            rule.cwe_id != "CWE-427"
            or expected_arguments is None
            or candidate.sink_argument_index not in expected_arguments
            or evaluation.evidence
        ):
            return "Python search-path neutralization scope is malformed."
        if evaluation.outcome is NeutralizationOutcome.NOT_PRESENT:
            if evaluation.reason_codes != (
                "no_recognized_search_path_neutralization",
            ):
                return "Search-path NOT_PRESENT reason is not canonical."
        elif evaluation.outcome is not NeutralizationOutcome.UNKNOWN:
            return (
                "Search-path profile may only return NOT_PRESENT or UNKNOWN."
            )
        return None
    if html_profile:
        if (
            rule.cwe_id != "CWE-79"
            or candidate.sink_target_path
            != PYTHON_HTTP_RESPONSE_RETURN_TARGET
            or candidate.sink_argument_index != 0
        ):
            return "Python markup neutralization scope is malformed."
        if evaluation.outcome is NeutralizationOutcome.NOT_PRESENT:
            if (
                evaluation.evidence
                or evaluation.reason_codes
                != ("no_recognized_markup_neutralization",)
            ):
                return "Markup NOT_PRESENT reason is not canonical."
            return None
        if evaluation.outcome is NeutralizationOutcome.UNKNOWN:
            return None
        if evaluation.outcome is not (
            NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT
        ):
            return "Markup profile reached an outcome it cannot claim."
        if evaluation.reason_codes != (
            "candidate_value_escaped_for_element_text",
        ):
            return "Markup EFFECTIVE reason is not canonical."
        escape_calls = {
            (call.span, call.target_path)
            for call in module.parsed_module.calls
            if call.target_path in PYTHON_HTML_ESCAPE_TARGETS
            and call.execution_kind is CallExecutionKind.RUNTIME
            and call.scope.kind is ScopeOwnershipKind.DEFINITION
            and call.scope.definition_id == candidate.function_definition_id
        }
        if len(evaluation.evidence) != 1:
            return "Escaped markup requires exactly one mechanism."
        item = evaluation.evidence[0]
        if (
            item.mechanism is not NeutralizationMechanism.PYTHON_HTML_ESCAPE
            or (item.span, item.target_path) not in escape_calls
            or item.protected_source_spans != (candidate.source_span,)
        ):
            return "Markup neutralization evidence is malformed."
        return None
    if random_profile:
        if (
            rule.cwe_id != "CWE-330"
            or candidate.sink_target_path != PYTHON_MODULE_STATE_STORE_TARGET
            or candidate.sink_argument_index != 0
            or evaluation.evidence
        ):
            return "Python randomness neutralization scope is malformed."
        if evaluation.outcome is NeutralizationOutcome.NOT_PRESENT:
            if evaluation.reason_codes != (
                "no_recognized_randomness_neutralization",
            ):
                return "Randomness NOT_PRESENT reason is not canonical."
        elif evaluation.outcome is not NeutralizationOutcome.UNKNOWN:
            return "Randomness profile may only return NOT_PRESENT or UNKNOWN."
        return None
    if not isinstance(context, CommandExecutionContext):
        return "Command neutralization requires CommandExecutionContext."
    protected_spans: set[SourceSpan] = set()
    calls_by_span: dict[SourceSpan, list[CallReference]] = {}
    for call in module.parsed_module.calls:
        calls_by_span.setdefault(call.span, []).append(call)
    protected_span_count = 0
    for evidence in evaluation.evidence:
        if (
            not isinstance(evidence.mechanism, NeutralizationMechanism)
            or evidence.mechanism is not NeutralizationMechanism.PYTHON_SHLEX_QUOTE
            or not isinstance(evidence.target_path, tuple)
            or evidence.target_path != ("shlex", "quote")
            or not isinstance(evidence.span, SourceSpan)
            or not source_span_is_within(evidence.span, function_span)
            or not isinstance(evidence.protected_source_spans, tuple)
            or not evidence.protected_source_spans
            or any(
                not source_span_is_within(value, function_span)
                for value in evidence.protected_source_spans
            )
        ):
            return "Neutralization evidence contains malformed copied values."
        if evidence.protected_source_spans != tuple(
            sorted(set(evidence.protected_source_spans), key=source_span_order_key)
        ):
            return "Protected source spans must be unique and explicitly ordered."
        protected_span_count += len(evidence.protected_source_spans)
        if protected_span_count > MAX_NEUTRALIZATION_PROTECTED_SOURCE_SPANS:
            return "Neutralization protected-source budget was exceeded."
        mechanism_calls = tuple(
            call
            for call in calls_by_span.get(evidence.span, ())
            if call.target_path == ("shlex", "quote")
            and call.execution_kind is CallExecutionKind.RUNTIME
            and call.scope.kind is ScopeOwnershipKind.DEFINITION
            and call.scope.definition_id == candidate.function_definition_id
        )
        source_calls = tuple(
            call
            for source_span in evidence.protected_source_spans
            for call in calls_by_span.get(source_span, ())
            if call.span in evidence.protected_source_spans
            and call.target_path in rule.taint_policy.source_call_targets
            and call.execution_kind is CallExecutionKind.RUNTIME
            and call.scope.kind is ScopeOwnershipKind.DEFINITION
            and call.scope.definition_id == candidate.function_definition_id
        )
        if len(mechanism_calls) != 1 or {call.span for call in source_calls} != set(
            evidence.protected_source_spans
        ):
            return "Neutralization evidence contains malformed mechanism provenance."
        protected_spans.update(evidence.protected_source_spans)
    if evaluation.evidence != tuple(
        sorted(set(evaluation.evidence), key=neutralization_evidence_order_key)
    ):
        return "Neutralization evidence must be unique and explicitly ordered."
    if evaluation.outcome is NeutralizationOutcome.NOT_PRESENT and evaluation.evidence:
        return "NOT_PRESENT cannot contain recognized neutralization evidence."
    expected_reason_by_outcome = {
        NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT: (
            "all_tracked_taint_posix_quoted_after_reviewed_command",
        ),
        NeutralizationOutcome.NOT_PRESENT: ("no_recognized_neutralization",),
        NeutralizationOutcome.INEFFECTIVE_FOR_CONTEXT: (
            "tainted_fragment_remains_unneutralized",
        ),
    }
    expected_reason = expected_reason_by_outcome.get(evaluation.outcome)
    if expected_reason is not None and evaluation.reason_codes != expected_reason:
        return "Decided neutralization outcome does not match its exact reason code."
    if (
        evaluation.outcome is NeutralizationOutcome.INEFFECTIVE_FOR_CONTEXT
        and not evaluation.evidence
    ):
        return "INEFFECTIVE_FOR_CONTEXT requires recognized mechanism evidence."
    if evaluation.outcome is NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT and (
        context.shell_profile is not ShellProfile.POSIX_SH
        or len(evaluation.evidence) != 1
        or candidate.source_span not in protected_spans
    ):
        return "Effective neutralization lacks POSIX context or source evidence."
    return None
