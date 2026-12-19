"""Deterministic SHA-256 ID generator for ModuleSemanticReadiness."""

import json
from hashlib import sha256

from ...parsers import LanguageId
from .function_semantic_readiness import FunctionSemanticReadiness
from .semantic_readiness_completeness import SemanticReadinessCompleteness


def module_semantic_readiness_id(
    schema_version: str,
    language_id: LanguageId,
    module_id: str,
    source_sha256: str,
    functions: tuple[FunctionSemanticReadiness, ...],
    completeness: SemanticReadinessCompleteness,
    component_versions: tuple[str, ...],
    resource_policy_sha256: str,
) -> str:
    """Generate canonical SHA-256 identifier for ModuleSemanticReadiness."""

    payload = {
        "schema_version": schema_version,
        "language_id": language_id.value,
        "module_id": module_id,
        "source_sha256": source_sha256,
        "functions": [f.readiness_id for f in functions],
        "completeness": completeness.value,
        "component_versions": list(component_versions),
        "resource_policy_sha256": resource_policy_sha256,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256(encoded).hexdigest()
