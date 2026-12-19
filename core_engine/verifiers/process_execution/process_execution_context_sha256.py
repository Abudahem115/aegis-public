"""Canonical digest for one process-execution context."""

import hashlib
import json

from .process_execution_context import ProcessExecutionContext
from .validate_process_execution_context import validate_process_execution_context


def process_execution_context_sha256(context: ProcessExecutionContext) -> str:
    """Hash the complete canonical process-execution context."""

    validate_process_execution_context(context)
    payload = json.dumps(
        {
            "context_schema_version": context.context_schema_version,
            "context_id": context.context_id,
            "context_version": context.context_version,
            "platform_profile": context.platform_profile.value,
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
