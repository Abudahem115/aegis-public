"""Copied Python function signature for one parser definition."""

from dataclasses import dataclass

from .python_parameter_fact import PythonParameterFact


@dataclass(frozen=True, slots=True)
class PythonFunctionSignature:
    """Describe a callable without retaining Tree-sitter Node objects."""

    definition_id: str
    decorated: bool
    parameters: tuple[PythonParameterFact, ...]
    unsupported_reasons: tuple[str, ...]
