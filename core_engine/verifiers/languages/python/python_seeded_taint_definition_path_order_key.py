"""Deterministic ordering for internal seeded paths."""

from .python_seeded_taint_definition_path import PythonSeededTaintDefinitionPath


def python_seeded_taint_definition_path_order_key(
    value: PythonSeededTaintDefinitionPath,
) -> tuple[str, str, tuple[str, ...]]:
    """Order by seed, endpoint definition, then exact path."""

    return value.seed_id, value.definition_id, value.definition_chain
