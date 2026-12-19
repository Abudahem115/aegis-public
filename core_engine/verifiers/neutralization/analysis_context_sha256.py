"""Canonical digest for any supported candidate analysis context."""

import hashlib
import json

from .analysis_context_kind_for_context import analysis_context_kind_for_context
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


def analysis_context_sha256(context: CandidateAnalysisContext) -> str:
    """Hash exact context semantics with an explicit discriminant."""

    payload: dict[str, str] = {
        "context_kind": analysis_context_kind_for_context(context).value,
        "context_schema_version": context.context_schema_version,
        "context_id": context.context_id,
        "context_version": context.context_version,
    }
    if isinstance(context, CommandExecutionContext):
        payload["shell_profile"] = context.shell_profile.value
    elif isinstance(context, CodeExecutionContext):
        payload["language_id"] = context.language_id.value
        payload["runtime_profile"] = context.runtime_profile
    elif isinstance(context, SqlExecutionContext):
        payload["language_id"] = context.language_id.value
        payload["binding_profile"] = context.binding_profile
    elif isinstance(context, FilesystemPathContext):
        payload["language_id"] = context.language_id.value
        payload["resolution_profile"] = context.resolution_profile
    elif isinstance(context, RandomnessQualityContext):
        payload["language_id"] = context.language_id.value
        payload["generator_profile"] = context.generator_profile
    elif isinstance(context, HtmlOutputContext):
        payload["language_id"] = context.language_id.value
        payload["markup_profile"] = context.markup_profile
    elif isinstance(context, ImportSearchPathContext):
        payload["language_id"] = context.language_id.value
        payload["resolution_profile"] = context.resolution_profile
    elif isinstance(context, CredentialMaterialContext):
        payload["language_id"] = context.language_id.value
        payload["provenance_profile"] = context.provenance_profile
    elif isinstance(context, ResourceLifetimeContext):
        payload["language_id"] = context.language_id.value
        payload["release_profile"] = context.release_profile
    elif isinstance(context, VariableBindingContext):
        payload["language_id"] = context.language_id.value
        payload["binding_profile"] = context.binding_profile
    elif isinstance(context, SequenceBoundsContext):
        payload["language_id"] = context.language_id.value
        payload["bounds_profile"] = context.bounds_profile
    else:
        raise TypeError(f"Unsupported analysis context type: {type(context).__name__}")
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()
