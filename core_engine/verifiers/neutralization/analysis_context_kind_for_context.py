"""Map a validated context contract to its explicit kind."""

from .analysis_context_kind import AnalysisContextKind
from .candidate_analysis_context import CandidateAnalysisContext
from .code_execution_context import CodeExecutionContext
from .command_execution_context import CommandExecutionContext
from .credential_material_context import CredentialMaterialContext
from .filesystem_path_context import FilesystemPathContext
from .html_output_context import HtmlOutputContext
from .import_search_path_context import ImportSearchPathContext
from .randomness_quality_context import RandomnessQualityContext
from .resource_lifetime_context import ResourceLifetimeContext
from .sequence_bounds_context import SequenceBoundsContext
from .sql_execution_context import SqlExecutionContext
from .variable_binding_context import VariableBindingContext


def analysis_context_kind_for_context(
    context: CandidateAnalysisContext,
) -> AnalysisContextKind:
    """Return context kind without inspecting rule IDs."""

    if isinstance(context, CommandExecutionContext):
        return AnalysisContextKind.COMMAND_EXECUTION
    if isinstance(context, CodeExecutionContext):
        return AnalysisContextKind.PYTHON_CODE_EXECUTION
    if isinstance(context, SqlExecutionContext):
        return AnalysisContextKind.SQL_EXECUTION
    if isinstance(context, FilesystemPathContext):
        return AnalysisContextKind.FILESYSTEM_PATH
    if isinstance(context, RandomnessQualityContext):
        return AnalysisContextKind.RANDOMNESS_QUALITY
    if isinstance(context, HtmlOutputContext):
        return AnalysisContextKind.HTML_OUTPUT
    if isinstance(context, ImportSearchPathContext):
        return AnalysisContextKind.IMPORT_SEARCH_PATH
    if isinstance(context, CredentialMaterialContext):
        return AnalysisContextKind.CREDENTIAL_MATERIAL
    if isinstance(context, ResourceLifetimeContext):
        return AnalysisContextKind.RESOURCE_LIFETIME
    if isinstance(context, VariableBindingContext):
        return AnalysisContextKind.VARIABLE_BINDING
    if isinstance(context, SequenceBoundsContext):
        return AnalysisContextKind.SEQUENCE_BOUNDS
    raise TypeError(f"Unsupported analysis context type: {type(context).__name__}")
