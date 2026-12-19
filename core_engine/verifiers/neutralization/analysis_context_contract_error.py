"""Validation dispatch for candidate-local analysis contexts."""

from .candidate_analysis_context import CandidateAnalysisContext
from .code_execution_context import CodeExecutionContext
from .code_execution_context_contract_error import (
    code_execution_context_contract_error,
)
from .command_execution_context import CommandExecutionContext
from .command_execution_context_contract_error import (
    command_execution_context_contract_error,
)
from .credential_material_context import CredentialMaterialContext
from .credential_material_context_contract_error import (
    credential_material_context_contract_error,
)
from .filesystem_path_context import FilesystemPathContext
from .filesystem_path_context_contract_error import (
    filesystem_path_context_contract_error,
)
from .html_output_context import HtmlOutputContext
from .html_output_context_contract_error import (
    html_output_context_contract_error,
)
from .import_search_path_context import ImportSearchPathContext
from .import_search_path_context_contract_error import (
    import_search_path_context_contract_error,
)
from .randomness_quality_context import RandomnessQualityContext
from .randomness_quality_context_contract_error import (
    randomness_quality_context_contract_error,
)
from .resource_lifetime_context import ResourceLifetimeContext
from .resource_lifetime_context_contract_error import (
    resource_lifetime_context_contract_error,
)
from .sequence_bounds_context import SequenceBoundsContext
from .sequence_bounds_context_contract_error import (
    sequence_bounds_context_contract_error,
)
from .sql_execution_context import SqlExecutionContext
from .sql_execution_context_contract_error import (
    sql_execution_context_contract_error,
)
from .variable_binding_context import VariableBindingContext
from .variable_binding_context_contract_error import (
    variable_binding_context_contract_error,
)


def analysis_context_contract_error(
    context: CandidateAnalysisContext | object,
) -> str | None:
    """Validate only an explicitly supported context contract."""

    if isinstance(context, CommandExecutionContext):
        return command_execution_context_contract_error(context)
    if isinstance(context, CodeExecutionContext):
        return code_execution_context_contract_error(context)
    if isinstance(context, SqlExecutionContext):
        return sql_execution_context_contract_error(context)
    if isinstance(context, FilesystemPathContext):
        return filesystem_path_context_contract_error(context)
    if isinstance(context, RandomnessQualityContext):
        return randomness_quality_context_contract_error(context)
    if isinstance(context, HtmlOutputContext):
        return html_output_context_contract_error(context)
    if isinstance(context, ImportSearchPathContext):
        return import_search_path_context_contract_error(context)
    if isinstance(context, CredentialMaterialContext):
        return credential_material_context_contract_error(context)
    if isinstance(context, ResourceLifetimeContext):
        return resource_lifetime_context_contract_error(context)
    if isinstance(context, VariableBindingContext):
        return variable_binding_context_contract_error(context)
    if isinstance(context, SequenceBoundsContext):
        return sequence_bounds_context_contract_error(context)
    return f"Unsupported analysis context type: {type(context).__name__}."
