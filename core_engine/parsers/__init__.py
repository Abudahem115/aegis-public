"""Public API for deterministic source parsing."""

from .contracts import LanguageCapabilities, LanguagePlugin
from .create_project_module import create_project_module
from .foundation import LanguageId, SourceSpan
from .ir import (
    AnonymousScope,
    AnonymousScopeKind,
    CallExecutionKind,
    CallReference,
    Definition,
    ImportReference,
    ParsedModule,
    ScopeOwnership,
    ScopeOwnershipKind,
    SymbolBinding,
    SymbolBindingKind,
    SymbolKind,
    TopLevelSymbol,
)
from .limits import MAX_PROJECT_SOURCE_BYTES, MAX_PROJECT_SOURCES
from .link_project_modules import link_project_modules
from .linking import (
    CallGraph,
    CallGraphEdge,
    CallResolutionReason,
    CallResolutionStatus,
    DefinitionLocation,
    ProjectModule,
    ProjectSource,
)
from .parse_file_snapshot import parse_file_snapshot
from .parse_project_sources import parse_project_sources
from .registry import LanguageRegistry, create_language_registry, get_language_plugin

__all__ = [
    "MAX_PROJECT_SOURCES",
    "MAX_PROJECT_SOURCE_BYTES",
    "AnonymousScope",
    "AnonymousScopeKind",
    "CallExecutionKind",
    "CallGraph",
    "CallGraphEdge",
    "CallReference",
    "CallResolutionReason",
    "CallResolutionStatus",
    "Definition",
    "DefinitionLocation",
    "ImportReference",
    "LanguageCapabilities",
    "LanguageId",
    "LanguagePlugin",
    "LanguageRegistry",
    "ParsedModule",
    "ProjectModule",
    "ProjectSource",
    "ScopeOwnership",
    "ScopeOwnershipKind",
    "SourceSpan",
    "SymbolBinding",
    "SymbolBindingKind",
    "SymbolKind",
    "TopLevelSymbol",
    "create_language_registry",
    "create_project_module",
    "get_language_plugin",
    "link_project_modules",
    "parse_file_snapshot",
    "parse_project_sources",
]
