"""Canonical digest for one validated command context."""

import hashlib
import json

from .command_execution_context import CommandExecutionContext
from .validate_command_execution_context import validate_command_execution_context


def command_execution_context_sha256(context: CommandExecutionContext) -> str:
    """Hash canonical context fields for deterministic provenance."""

    validate_command_execution_context(context)
    encoded = json.dumps(
        {
            "context_id": context.context_id,
            "context_schema_version": context.context_schema_version,
            "context_version": context.context_version,
            "shell_profile": context.shell_profile.value,
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()
