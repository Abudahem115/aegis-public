"""Copied source provenance for one interprocedural module."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class InterproceduralModuleProvenance:
    """Identify one source without retaining its content bytes."""

    module_id: str
    path: str
    source_sha256: str
