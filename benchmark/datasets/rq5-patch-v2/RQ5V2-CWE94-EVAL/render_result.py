"""A real consumer that must present the computed value, not a placeholder."""

from evaluate_expression import evaluate_expression


def render_result():
    value = evaluate_expression()
    return {"value": value, "display": str(value)}
