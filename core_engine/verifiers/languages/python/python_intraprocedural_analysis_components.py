"""Resolve a Python rule profile to executable context and analyzer code."""

from dataclasses import dataclass

from ....exceptions import VerifierContractError
from ....parsers.languages.python.python_conditional_binding_target import (
    PYTHON_CONDITIONAL_BINDING_TARGET,
)
from ....parsers.languages.python.python_credential_argument_target import (
    PYTHON_CREDENTIAL_ARGUMENT_TARGET,
)
from ....parsers.languages.python.python_db_cursor_target import (
    PYTHON_DB_CURSOR_EXECUTE_TARGET,
)
from ....parsers.languages.python.python_http_response_return_target import (
    PYTHON_HTTP_RESPONSE_RETURN_TARGET,
)
from ....parsers.languages.python.python_literal_string_target import (
    PYTHON_LITERAL_STRING_TARGET,
)
from ....parsers.languages.python.python_local_read_target import (
    PYTHON_LOCAL_READ_TARGET,
)
from ....parsers.languages.python.python_module_state_store_target import (
    PYTHON_MODULE_STATE_STORE_TARGET,
)
from ....parsers.languages.python.python_resource_binding_target import (
    PYTHON_RESOURCE_BINDING_TARGET,
    PYTHON_RESOURCE_CONSTRUCTORS,
)
from ....parsers.languages.python.python_sequence_index_targets import (
    PYTHON_INDEXED_READ_TARGET,
    PYTHON_SIZED_CONTAINER_TARGET,
)
from ...contracts import NeutralizationAnalyzerPlugin, TaintAnalyzerPlugin
from ...neutralization import (
    CandidateAnalysisContext,
    ShellProfile,
    command_execution_context_for_shell_profile,
    python_code_execution_context,
    python_credential_material_context,
    python_filesystem_path_context,
    python_html_output_context,
    python_import_search_path_context,
    python_randomness_quality_context,
    python_resource_lifetime_context,
    python_sequence_bounds_context,
    python_sql_execution_context,
    python_variable_binding_context,
)
from ...rules import TaintRuleDefinition
from ...rules.languages.python.analysis_profile_constants import (
    PYTHON_CWE_22_FILE_OPEN_ANALYSIS_PROFILE,
    PYTHON_CWE_22_FILE_OPEN_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE,
    PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_78_OS_SYSTEM_REQUEST_ANALYSIS_PROFILE,
    PYTHON_CWE_78_OS_SYSTEM_REQUEST_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_78_SUBPROCESS_SHELL_ANALYSIS_PROFILE,
    PYTHON_CWE_78_SUBPROCESS_SHELL_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_79_RESPONSE_RETURN_ANALYSIS_PROFILE,
    PYTHON_CWE_79_RESPONSE_RETURN_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_89_SQL_EXECUTE_ANALYSIS_PROFILE,
    PYTHON_CWE_89_SQL_EXECUTE_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_94_EVAL_EXEC_ANALYSIS_PROFILE,
    PYTHON_CWE_94_EVAL_EXEC_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_94_EVAL_EXEC_REQUEST_ANALYSIS_PROFILE,
    PYTHON_CWE_94_EVAL_EXEC_REQUEST_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_125_SEQUENCE_INDEX_ANALYSIS_PROFILE,
    PYTHON_CWE_125_SEQUENCE_INDEX_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_259_CREDENTIAL_ANALYSIS_PROFILE,
    PYTHON_CWE_259_CREDENTIAL_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_330_MODULE_RANDOM_ANALYSIS_PROFILE,
    PYTHON_CWE_330_MODULE_RANDOM_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_427_IMPORT_PATH_ANALYSIS_PROFILE,
    PYTHON_CWE_427_IMPORT_PATH_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_457_UNINITIALIZED_READ_ANALYSIS_PROFILE,
    PYTHON_CWE_457_UNINITIALIZED_READ_ANALYSIS_PROFILE_VERSION,
    PYTHON_CWE_772_RESOURCE_RELEASE_ANALYSIS_PROFILE,
    PYTHON_CWE_772_RESOURCE_RELEASE_ANALYSIS_PROFILE_VERSION,
    PYTHON_FILE_OPEN_SINK_TARGETS,
    PYTHON_IMPORT_PATH_SINK_ARGUMENTS,
    PYTHON_IMPORT_PATH_SINK_TARGETS,
    PYTHON_SUBPROCESS_SHELL_SINK_TARGETS,
    PYTHON_WEAK_RANDOM_SOURCE_TARGETS,
)
from ...rules.languages.python.python_request_source_targets import (
    PYTHON_REQUEST_SOURCE_TARGETS,
)
from .python_binding_neutralization_analyzer_plugin import (
    PythonBindingNeutralizationAnalyzerPlugin,
)
from .python_code_execution_neutralization_analyzer_plugin import (
    PythonCodeExecutionNeutralizationAnalyzerPlugin,
)
from .python_code_execution_taint_analyzer_plugin import (
    PythonCodeExecutionTaintAnalyzerPlugin,
)
from .python_credential_neutralization_analyzer_plugin import (
    PythonCredentialNeutralizationAnalyzerPlugin,
)
from .python_file_open_neutralization_analyzer_plugin import (
    PythonFileOpenNeutralizationAnalyzerPlugin,
)
from .python_html_neutralization_analyzer_plugin import (
    PythonHtmlNeutralizationAnalyzerPlugin,
)
from .python_import_path_neutralization_analyzer_plugin import (
    PythonImportPathNeutralizationAnalyzerPlugin,
)
from .python_neutralization_analyzer_plugin import PythonNeutralizationAnalyzerPlugin
from .python_resource_neutralization_analyzer_plugin import (
    PythonResourceNeutralizationAnalyzerPlugin,
)
from .python_sequence_neutralization_analyzer_plugin import (
    PythonSequenceNeutralizationAnalyzerPlugin,
)
from .python_sql_neutralization_analyzer_plugin import (
    PythonSqlNeutralizationAnalyzerPlugin,
)
from .python_taint_analyzer_plugin import PythonTaintAnalyzerPlugin
from .python_weak_random_neutralization_analyzer_plugin import (
    PythonWeakRandomNeutralizationAnalyzerPlugin,
)


@dataclass(frozen=True, slots=True)
class PythonIntraproceduralAnalysisComponents:
    """Runtime components selected by exact analysis-profile identity."""

    context: CandidateAnalysisContext
    taint_plugin: TaintAnalyzerPlugin
    neutralization_plugin: NeutralizationAnalyzerPlugin


def python_intraprocedural_analysis_components(
    rule: TaintRuleDefinition,
    shell_profile: ShellProfile,
) -> PythonIntraproceduralAnalysisComponents:
    """Resolve an implemented profile without inspecting rule or CWE names."""

    profile = (rule.analysis_profile_id, rule.analysis_profile_version)
    if profile == (
        PYTHON_CWE_125_SEQUENCE_INDEX_ANALYSIS_PROFILE,
        PYTHON_CWE_125_SEQUENCE_INDEX_ANALYSIS_PROFILE_VERSION,
    ):
        # The container and the read are both resolved by the parser,
        # which is also where the range question was answered: this
        # rule only ever sees an index that already names no element.
        if (
            rule.cwe_id != "CWE-125"
            or rule.taint_policy.source_call_targets
            != (PYTHON_SIZED_CONTAINER_TARGET,)
            or rule.taint_policy.sink_call_targets
            != (PYTHON_INDEXED_READ_TARGET,)
            or tuple(
                (sink.target_path, sink.argument_indices) for sink in rule.sinks
            )
            != ((PYTHON_INDEXED_READ_TARGET, (0,)),)
        ):
            raise VerifierContractError(
                "Python sequence profile rejected incompatible rule "
                "semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=python_sequence_bounds_context(),
            taint_plugin=PythonTaintAnalyzerPlugin(),
            neutralization_plugin=(
                PythonSequenceNeutralizationAnalyzerPlugin()
            ),
        )
    if profile == (
        PYTHON_CWE_457_UNINITIALIZED_READ_ANALYSIS_PROFILE,
        PYTHON_CWE_457_UNINITIALIZED_READ_ANALYSIS_PROFILE_VERSION,
    ):
        # A binding a branch can skip is the source and a read of that
        # name is the sink, so the recorded flow states a risk. Whether
        # an entry-unbound definition also reaches the read is the
        # slice's question, and the data-flow layer already answered it.
        if (
            rule.cwe_id != "CWE-457"
            or rule.taint_policy.source_call_targets
            != (PYTHON_CONDITIONAL_BINDING_TARGET,)
            or rule.taint_policy.sink_call_targets
            != (PYTHON_LOCAL_READ_TARGET,)
            or tuple(
                (sink.target_path, sink.argument_indices) for sink in rule.sinks
            )
            != ((PYTHON_LOCAL_READ_TARGET, (0,)),)
        ):
            raise VerifierContractError(
                "Python binding profile rejected incompatible rule "
                "semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=python_variable_binding_context(),
            taint_plugin=PythonTaintAnalyzerPlugin(),
            neutralization_plugin=(
                PythonBindingNeutralizationAnalyzerPlugin()
            ),
        )
    if profile == (
        PYTHON_CWE_772_RESOURCE_RELEASE_ANALYSIS_PROFILE,
        PYTHON_CWE_772_RESOURCE_RELEASE_ANALYSIS_PROFILE_VERSION,
    ):
        # The flow is short by design -- the acquiring call into the name
        # that holds it -- because the question that decides the finding is
        # the slice's: was it released.
        if (
            rule.cwe_id != "CWE-772"
            or rule.taint_policy.source_call_targets
            != PYTHON_RESOURCE_CONSTRUCTORS
            or rule.taint_policy.sink_call_targets
            != (PYTHON_RESOURCE_BINDING_TARGET,)
            or tuple(
                (sink.target_path, sink.argument_indices) for sink in rule.sinks
            )
            != ((PYTHON_RESOURCE_BINDING_TARGET, (0,)),)
        ):
            raise VerifierContractError(
                "Python resource profile rejected incompatible rule "
                "semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=python_resource_lifetime_context(),
            taint_plugin=PythonTaintAnalyzerPlugin(),
            neutralization_plugin=(
                PythonResourceNeutralizationAnalyzerPlugin()
            ),
        )
    if profile == (
        PYTHON_CWE_259_CREDENTIAL_ANALYSIS_PROFILE,
        PYTHON_CWE_259_CREDENTIAL_ANALYSIS_PROFILE_VERSION,
    ):
        # The only rule whose *source* is resolved rather than declared: a
        # constant has no call to name. The ordinary taint plugin follows
        # it, because a literal travels through assignments like any other
        # value.
        if (
            rule.cwe_id != "CWE-259"
            or rule.taint_policy.source_call_targets
            != (PYTHON_LITERAL_STRING_TARGET,)
            or rule.taint_policy.sink_call_targets
            != (PYTHON_CREDENTIAL_ARGUMENT_TARGET,)
            or tuple(
                (sink.target_path, sink.argument_indices) for sink in rule.sinks
            )
            != ((PYTHON_CREDENTIAL_ARGUMENT_TARGET, (0,)),)
        ):
            raise VerifierContractError(
                "Python credential profile rejected incompatible rule "
                "semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=python_credential_material_context(),
            taint_plugin=PythonTaintAnalyzerPlugin(),
            neutralization_plugin=(
                PythonCredentialNeutralizationAnalyzerPlugin()
            ),
        )
    if profile == (
        PYTHON_CWE_427_IMPORT_PATH_ANALYSIS_PROFILE,
        PYTHON_CWE_427_IMPORT_PATH_ANALYSIS_PROFILE_VERSION,
    ):
        # The ordinary taint plugin. What is particular to this family is
        # the argument: `insert` takes the position first, so its directory
        # is argument one while `append` and `extend` take theirs first.
        if (
            rule.cwe_id != "CWE-427"
            or rule.taint_policy.source_call_targets
            != PYTHON_REQUEST_SOURCE_TARGETS
            or rule.taint_policy.sink_call_targets
            != PYTHON_IMPORT_PATH_SINK_TARGETS
            or tuple(
                (sink.target_path, sink.argument_indices) for sink in rule.sinks
            )
            != tuple(
                (target, PYTHON_IMPORT_PATH_SINK_ARGUMENTS[target])
                for target in PYTHON_IMPORT_PATH_SINK_TARGETS
            )
        ):
            raise VerifierContractError(
                "Python sys.path profile rejected incompatible rule "
                "semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=python_import_search_path_context(),
            taint_plugin=PythonTaintAnalyzerPlugin(),
            neutralization_plugin=(
                PythonImportPathNeutralizationAnalyzerPlugin()
            ),
        )
    if profile == (
        PYTHON_CWE_79_RESPONSE_RETURN_ANALYSIS_PROFILE,
        PYTHON_CWE_79_RESPONSE_RETURN_ANALYSIS_PROFILE_VERSION,
    ):
        # The ordinary taint plugin: a response body is a string built
        # like any other. What is specific here is the markup context and
        # a slice that can clear a candidate, because escaping for element
        # text is a real operation with a real name.
        if (
            rule.cwe_id != "CWE-79"
            or rule.taint_policy.source_call_targets
            != PYTHON_REQUEST_SOURCE_TARGETS
            or rule.taint_policy.sink_call_targets
            != (PYTHON_HTTP_RESPONSE_RETURN_TARGET,)
            or tuple(
                (sink.target_path, sink.argument_indices) for sink in rule.sinks
            )
            != ((PYTHON_HTTP_RESPONSE_RETURN_TARGET, (0,)),)
        ):
            raise VerifierContractError(
                "Python response-return profile rejected incompatible rule "
                "semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=python_html_output_context(),
            taint_plugin=PythonTaintAnalyzerPlugin(),
            neutralization_plugin=PythonHtmlNeutralizationAnalyzerPlugin(),
        )
    if profile == (
        PYTHON_CWE_330_MODULE_RANDOM_ANALYSIS_PROFILE,
        PYTHON_CWE_330_MODULE_RANDOM_ANALYSIS_PROFILE_VERSION,
    ):
        # The ordinary taint plugin again. What is specific to this family
        # is that both ends are unusual -- the source is the program's own
        # generator call and the sink is a store the parser resolved -- and
        # neither of those is something the value flow needs to know.
        if (
            rule.cwe_id != "CWE-330"
            or rule.taint_policy.source_call_targets
            != PYTHON_WEAK_RANDOM_SOURCE_TARGETS
            or rule.taint_policy.sink_call_targets
            != (PYTHON_MODULE_STATE_STORE_TARGET,)
            or tuple(
                (sink.target_path, sink.argument_indices) for sink in rule.sinks
            )
            != ((PYTHON_MODULE_STATE_STORE_TARGET, (0,)),)
        ):
            raise VerifierContractError(
                "Python module-random profile rejected incompatible rule "
                "semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=python_randomness_quality_context(),
            taint_plugin=PythonTaintAnalyzerPlugin(),
            neutralization_plugin=(
                PythonWeakRandomNeutralizationAnalyzerPlugin()
            ),
        )
    if profile == (
        PYTHON_CWE_22_FILE_OPEN_ANALYSIS_PROFILE,
        PYTHON_CWE_22_FILE_OPEN_ANALYSIS_PROFILE_VERSION,
    ):
        # The ordinary taint plugin: a path is a string built like any
        # other. What is specific to the filesystem is the context and a
        # neutralization slice that models no neutralizer, because the
        # thing the corpus uses as one is a rejection guard the path
        # constraint refuses rather than a containment proof.
        if (
            rule.cwe_id != "CWE-22"
            or rule.taint_policy.source_call_targets
            != PYTHON_REQUEST_SOURCE_TARGETS
            or rule.taint_policy.sink_call_targets
            != PYTHON_FILE_OPEN_SINK_TARGETS
            or tuple(
                (sink.target_path, sink.argument_indices) for sink in rule.sinks
            )
            != tuple((target, (0,)) for target in PYTHON_FILE_OPEN_SINK_TARGETS)
        ):
            raise VerifierContractError(
                "Python file-open profile rejected incompatible rule "
                "semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=python_filesystem_path_context(),
            taint_plugin=PythonTaintAnalyzerPlugin(),
            neutralization_plugin=PythonFileOpenNeutralizationAnalyzerPlugin(),
        )
    if profile == (
        PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE,
        PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE_VERSION,
    ):
        if (
            rule.cwe_id != "CWE-78"
            or rule.taint_policy.source_call_targets != (("input",),)
            or rule.taint_policy.sink_call_targets != (("os", "system"),)
            or tuple((sink.target_path, sink.argument_indices) for sink in rule.sinks)
            != ((("os", "system"), (0,)),)
        ):
            raise VerifierContractError(
                "Python os.system analysis profile rejected incompatible rule semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=command_execution_context_for_shell_profile(shell_profile),
            taint_plugin=PythonTaintAnalyzerPlugin(),
            neutralization_plugin=PythonNeutralizationAnalyzerPlugin(),
        )
    if profile == (
        PYTHON_CWE_78_OS_SYSTEM_REQUEST_ANALYSIS_PROFILE,
        PYTHON_CWE_78_OS_SYSTEM_REQUEST_ANALYSIS_PROFILE_VERSION,
    ):
        # Same components as the frozen os.system profile: the shell profile,
        # the command grammar and the neutralization slice are unchanged, and
        # only the declared source family differs. The guard stays exact --
        # precisely the reviewed source set, not a superset of the rule's own
        # choosing.
        if (
            rule.cwe_id != "CWE-78"
            or rule.taint_policy.source_call_targets
            != PYTHON_REQUEST_SOURCE_TARGETS
            or rule.taint_policy.sink_call_targets != (("os", "system"),)
            or tuple((sink.target_path, sink.argument_indices) for sink in rule.sinks)
            != ((("os", "system"), (0,)),)
        ):
            raise VerifierContractError(
                "Python request-source os.system profile rejected incompatible "
                "rule semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=command_execution_context_for_shell_profile(shell_profile),
            taint_plugin=PythonTaintAnalyzerPlugin(),
            neutralization_plugin=PythonNeutralizationAnalyzerPlugin(),
        )
    if profile == (
        PYTHON_CWE_78_SUBPROCESS_SHELL_ANALYSIS_PROFILE,
        PYTHON_CWE_78_SUBPROCESS_SHELL_ANALYSIS_PROFILE_VERSION,
    ):
        # The same command context and command grammar as os.system. What the
        # sink changes is that reaching a shell is now a per-call question, and
        # the neutralization slice answers it before reading the argument as a
        # command line.
        if (
            rule.cwe_id != "CWE-78"
            or rule.taint_policy.source_call_targets
            != PYTHON_REQUEST_SOURCE_TARGETS
            or rule.taint_policy.sink_call_targets
            != PYTHON_SUBPROCESS_SHELL_SINK_TARGETS
            or tuple((sink.target_path, sink.argument_indices) for sink in rule.sinks)
            != tuple(
                (target, (0,)) for target in PYTHON_SUBPROCESS_SHELL_SINK_TARGETS
            )
        ):
            raise VerifierContractError(
                "Python subprocess-shell profile rejected incompatible rule "
                "semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=command_execution_context_for_shell_profile(shell_profile),
            taint_plugin=PythonTaintAnalyzerPlugin(),
            neutralization_plugin=PythonNeutralizationAnalyzerPlugin(),
        )
    if profile == (
        PYTHON_CWE_89_SQL_EXECUTE_ANALYSIS_PROFILE,
        PYTHON_CWE_89_SQL_EXECUTE_ANALYSIS_PROFILE_VERSION,
    ):
        # The ordinary taint plugin: a statement is a value built like any
        # other, and nothing about a cursor changes how it is built. What is
        # specific to SQL is the context and the neutralization slice.
        if (
            rule.cwe_id != "CWE-89"
            or rule.taint_policy.source_call_targets
            != PYTHON_REQUEST_SOURCE_TARGETS
            or rule.taint_policy.sink_call_targets
            != (PYTHON_DB_CURSOR_EXECUTE_TARGET,)
            or tuple((sink.target_path, sink.argument_indices) for sink in rule.sinks)
            != ((PYTHON_DB_CURSOR_EXECUTE_TARGET, (0,)),)
        ):
            raise VerifierContractError(
                "Python cursor-execute profile rejected incompatible rule "
                "semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=python_sql_execution_context(),
            taint_plugin=PythonTaintAnalyzerPlugin(),
            neutralization_plugin=PythonSqlNeutralizationAnalyzerPlugin(),
        )
    if profile == (
        PYTHON_CWE_94_EVAL_EXEC_ANALYSIS_PROFILE,
        PYTHON_CWE_94_EVAL_EXEC_ANALYSIS_PROFILE_VERSION,
    ):
        if (
            rule.cwe_id != "CWE-94"
            or rule.taint_policy.source_call_targets != (("input",),)
            or rule.taint_policy.sink_call_targets != (("eval",), ("exec",))
            or tuple((sink.target_path, sink.argument_indices) for sink in rule.sinks)
            != ((("eval",), (0,)), (("exec",), (0,)))
        ):
            raise VerifierContractError(
                "Python eval/exec analysis profile rejected incompatible rule semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=python_code_execution_context(),
            taint_plugin=PythonCodeExecutionTaintAnalyzerPlugin(),
            neutralization_plugin=PythonCodeExecutionNeutralizationAnalyzerPlugin(),
        )
    if profile == (
        PYTHON_CWE_94_EVAL_EXEC_REQUEST_ANALYSIS_PROFILE,
        PYTHON_CWE_94_EVAL_EXEC_REQUEST_ANALYSIS_PROFILE_VERSION,
    ):
        # Same components as the frozen eval/exec profile. Only the declared
        # source family differs, and the guard is as exact here as there:
        # the rule must name precisely the reviewed source set, not a superset
        # of its own choosing.
        if (
            rule.cwe_id != "CWE-94"
            or rule.taint_policy.source_call_targets
            != PYTHON_REQUEST_SOURCE_TARGETS
            or rule.taint_policy.sink_call_targets != (("eval",), ("exec",))
            or tuple((sink.target_path, sink.argument_indices) for sink in rule.sinks)
            != ((("eval",), (0,)), (("exec",), (0,)))
        ):
            raise VerifierContractError(
                "Python request-source eval/exec profile rejected incompatible "
                "rule semantics."
            )
        return PythonIntraproceduralAnalysisComponents(
            context=python_code_execution_context(),
            taint_plugin=PythonCodeExecutionTaintAnalyzerPlugin(),
            neutralization_plugin=PythonCodeExecutionNeutralizationAnalyzerPlugin(),
        )
    raise VerifierContractError(
        "Python intraprocedural rule selected an unimplemented analysis profile.",
        f"Profile: {rule.analysis_profile_id}@{rule.analysis_profile_version}.",
    )
