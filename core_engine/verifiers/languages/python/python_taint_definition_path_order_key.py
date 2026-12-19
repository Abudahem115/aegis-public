"""Deterministic ordering for Python taint definition paths."""

from .python_taint_definition_path import PythonTaintDefinitionPath


def python_taint_definition_path_order_key(
    value: PythonTaintDefinitionPath,
) -> tuple[int, int, tuple[str, ...], str, tuple[str, ...]]:
    """Order source paths by coordinates, target, and definition chain."""

    return (
        value.source_span.start_byte,
        value.source_span.end_byte,
        value.source_target_path,
        value.definition_id,
        value.definition_chain,
    )
