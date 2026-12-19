"""Deterministic SHA-256 ID generator for ModuleLiteralLocations."""

import json
from hashlib import sha256

from ...parsers import LanguageId
from .function_literal_locations import FunctionLiteralLocations
from .literal_location_completeness import LiteralLocationCompleteness


def module_literal_locations_id(
    schema_version: str,
    language_id: LanguageId,
    module_id: str,
    source_sha256: str,
    functions: tuple[FunctionLiteralLocations, ...],
    completeness: LiteralLocationCompleteness,
    resource_policy_sha256: str,
) -> str:
    """Generate canonical SHA-256 identifier for ModuleLiteralLocations."""

    payload = {
        "schema_version": schema_version,
        "language_id": language_id.value,
        "module_id": module_id,
        "source_sha256": source_sha256,
        "functions": [
            {
                "definition_id": f.definition_id,
                "locations": [loc.location_id for loc in f.locations],
                "flows": [flow.flow_id for flow in f.flows],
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
