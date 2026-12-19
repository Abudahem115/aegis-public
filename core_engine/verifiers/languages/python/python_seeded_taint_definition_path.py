"""Internal seeded reaching-definition path for the Python bridge."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class PythonSeededTaintDefinitionPath:
    """Carry one immutable boundary seed through callee definitions."""

    seed_id: str
    definition_id: str
    definition_chain: tuple[str, ...]
