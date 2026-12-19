"""Deterministic SHA-256 ID generator for ModuleExceptionSemantics."""

import json
from hashlib import sha256

from ...parsers import LanguageId
from .exception_boundary_completeness import ExceptionBoundaryCompleteness
from .function_exception_semantics import FunctionExceptionSemantics


def module_exception_semantics_id(
    schema_version: str,
    language_id: LanguageId,
    module_id: str,
    source_sha256: str,
    functions: tuple[FunctionExceptionSemantics, ...],
    completeness: ExceptionBoundaryCompleteness,
    resource_policy_sha256: str,
) -> str:
    """Generate canonical SHA-256 identifier for ModuleExceptionSemantics."""

    payload = {
        "schema_version": schema_version,
        "language_id": language_id.value,
        "module_id": module_id,
        "source_sha256": source_sha256,
        "functions": [
            {
                "definition_id": f.definition_id,
                "boundaries": [b.boundary_id for b in f.boundaries],
                "completeness": f.completeness.value,
                "uncertainty_reasons": [r.value for r in f.uncertainty_reasons],
            }
            for f in functions
        ],
        "completeness": completeness.value,
        "resource_policy_sha256": resource_policy_sha256,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
