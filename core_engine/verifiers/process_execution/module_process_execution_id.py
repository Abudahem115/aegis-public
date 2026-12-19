"""Canonical identity for a module process-execution result."""

import hashlib
import json

from .module_process_execution import ModuleProcessExecution


def module_process_execution_id(result: ModuleProcessExecution) -> str:
    """Digest exact provenance, context, invocations, and uncertainty."""

    payload = json.dumps(
        {
            "completeness": result.completeness.value,
            "context": [
                result.context_schema_version,
                result.context_id,
                result.context_version,
                result.context_sha256,
                result.platform_profile.value,
            ],
            "grammar": [
                result.grammar_name,
                result.grammar_version,
                result.grammar_abi_version,
            ],
            "invocations": [value.evaluation_id for value in result.invocations],
            "language_id": result.language_id.value,
            "limitations": result.limitations,
            "module_id": result.module_id,
            "parser": [result.parser_name, result.parser_version],
            "path": result.path,
            "policy": [
                result.policy_id,
                result.policy_version,
                result.policy_sha256,
            ],
            "process_execution_schema_version": (
                result.process_execution_schema_version
            ),
            "source_sha256": result.source_sha256,
            "taint_schema_version": result.taint_schema_version,
            "uncertainties": [
                [
                    value.function_definition_id,
                    value.syntax_kind,
                    value.span.start_byte,
                    value.span.end_byte,
                    value.reason,
                ]
                for value in result.uncertainties
            ],
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"process-execution:{hashlib.sha256(payload).hexdigest()}"
