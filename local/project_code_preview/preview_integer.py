"""JSON integers exclude booleans and have explicit wire budgets."""

from local.sandbox.sandbox_execution_error import SandboxExecutionError


def preview_integer(value: object, maximum: int, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise SandboxExecutionError("Project-code preview integer is out of bounds.")
    return value
