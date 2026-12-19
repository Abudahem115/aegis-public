"""One immutable call-graph edge or explicit unresolved call fact."""

from dataclasses import dataclass

from ..ir import CallReference
from .call_resolution_reason import CallResolutionReason
from .call_resolution_status import CallResolutionStatus
from .definition_location import DefinitionLocation


@dataclass(frozen=True, slots=True)
class CallGraphEdge:
    """Connect one call to one unique target under the current static fact model."""

    caller_module_id: str
    caller_definition_id: str | None
    caller_scope_id: str | None
    call: CallReference
    status: CallResolutionStatus
    reason: CallResolutionReason
    callee: DefinitionLocation | None
