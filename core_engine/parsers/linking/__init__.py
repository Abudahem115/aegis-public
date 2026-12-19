"""Language-neutral immutable cross-module linking contracts."""

from .call_graph import CallGraph
from .call_graph_edge import CallGraphEdge
from .call_resolution_reason import CallResolutionReason
from .call_resolution_status import CallResolutionStatus
from .definition_location import DefinitionLocation
from .project_module import ProjectModule
from .project_source import ProjectSource
from .validate_call_graph import validate_call_graph

__all__ = [
    "CallGraph",
    "CallGraphEdge",
    "CallResolutionReason",
    "CallResolutionStatus",
    "DefinitionLocation",
    "ProjectModule",
    "ProjectSource",
    "validate_call_graph",
]
