"""Digest syntax only: the projection cannot authenticate an engine hash."""

import re

from local.sandbox.sandbox_execution_error import SandboxExecutionError


def preview_digest(value: object) -> str:
    if type(value) is not str or re.fullmatch("[0-9a-f]{64}", value) is None:
        raise SandboxExecutionError("Project-code preview digest syntax is invalid.")
    return value
