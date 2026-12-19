"""One explicitly identified parsed project module."""

from dataclasses import dataclass

from ..ir import ParsedModule


@dataclass(frozen=True, slots=True)
class ProjectModule:
    """Bind a caller-supplied stable module ID to immutable parser IR."""

    module_id: str
    parsed_module: ParsedModule
