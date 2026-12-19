"""Deterministic ordering for process invocation evaluations."""

from .process_invocation_evaluation import ProcessInvocationEvaluation


def process_invocation_evaluation_order_key(
    evaluation: ProcessInvocationEvaluation,
) -> tuple[int, int, str, str]:
    """Order invocations by source position and stable identity."""

    return (
        evaluation.span.start_byte,
        evaluation.span.end_byte,
        ".".join(evaluation.target_path),
        evaluation.evaluation_id,
    )
