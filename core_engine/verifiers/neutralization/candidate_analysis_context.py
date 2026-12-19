"""Shared type for supported candidate-local analysis contexts."""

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

type CandidateAnalysisContext = (
    CommandExecutionContext
    | CodeExecutionContext
    | SqlExecutionContext
    | FilesystemPathContext
    | RandomnessQualityContext
    | HtmlOutputContext
    | ImportSearchPathContext
    | CredentialMaterialContext
    | ResourceLifetimeContext
    | VariableBindingContext
    | SequenceBoundsContext
)
