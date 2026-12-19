"""Deterministic ordering for process-execution uncertainty."""

from .process_execution_uncertainty import ProcessExecutionUncertainty


def process_execution_uncertainty_order_key(
    uncertainty: ProcessExecutionUncertainty,
) -> tuple[str, int, int, str, str]:
    """Order uncertainty independently of collection insertion order."""

    return (
        uncertainty.function_definition_id,
        uncertainty.span.start_byte,
        uncertainty.span.end_byte,
        uncertainty.syntax_kind,
        uncertainty.reason,
    )
