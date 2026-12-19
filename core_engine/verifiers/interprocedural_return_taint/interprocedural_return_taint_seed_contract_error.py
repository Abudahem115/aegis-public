"""Contract validation for InterproceduralReturnTaintSeed."""

from .interprocedural_return_taint_completeness import (
    InterproceduralReturnTaintCompleteness,
)
from .interprocedural_return_taint_seed import InterproceduralReturnTaintSeed
from .interprocedural_return_taint_seed_id import (
    interprocedural_return_taint_seed_id,
)


def interprocedural_return_taint_seed_contract_error(
    seed: InterproceduralReturnTaintSeed,
) -> str | None:
    """Validate that InterproceduralReturnTaintSeed obeys contract and digest rules."""

    if not isinstance(seed.seed_id, str) or not seed.seed_id:
        return "InterproceduralReturnTaintSeed seed_id must be a non-empty string."
    if not isinstance(seed.return_binding_id, str) or not seed.return_binding_id:
        return "InterproceduralReturnTaintSeed return_binding_id must be a non-empty string."
    if not isinstance(seed.callee_taint_flow_id, str) or not seed.callee_taint_flow_id:
        return "InterproceduralReturnTaintSeed callee_taint_flow_id must be a non-empty string."
    if not isinstance(seed.return_site_id, str) or not seed.return_site_id:
        return (
            "InterproceduralReturnTaintSeed return_site_id must be a non-empty string."
        )
    if not isinstance(seed.call_edge_id, str) or not seed.call_edge_id:
        return "InterproceduralReturnTaintSeed call_edge_id must be a non-empty string."
    if not isinstance(seed.call_site_id, str) or not seed.call_site_id:
        return "InterproceduralReturnTaintSeed call_site_id must be a non-empty string."
    if not isinstance(seed.caller_call_value_id, str) or not seed.caller_call_value_id:
        return "InterproceduralReturnTaintSeed caller_call_value_id must be a non-empty string."
    if not isinstance(seed.caller_module_id, str) or not seed.caller_module_id:
        return "InterproceduralReturnTaintSeed caller_module_id must be a non-empty string."
    if (
        not isinstance(seed.caller_source_sha256, str)
        or len(seed.caller_source_sha256) != 64
    ):
        return "InterproceduralReturnTaintSeed caller_source_sha256 must be a 64-char SHA-256 hex string."
    if not isinstance(seed.callee_module_id, str) or not seed.callee_module_id:
        return "InterproceduralReturnTaintSeed callee_module_id must be a non-empty string."
    if (
        not isinstance(seed.callee_source_sha256, str)
        or len(seed.callee_source_sha256) != 64
    ):
        return "InterproceduralReturnTaintSeed callee_source_sha256 must be a 64-char SHA-256 hex string."
    if not isinstance(seed.completeness, InterproceduralReturnTaintCompleteness):
        return "InterproceduralReturnTaintSeed completeness must be an InterproceduralReturnTaintCompleteness member."

    expected_id = interprocedural_return_taint_seed_id(
        seed.return_binding_id,
        seed.callee_taint_flow_id,
        seed.return_site_id,
        seed.call_edge_id,
        seed.call_site_id,
        seed.caller_call_value_id,
        seed.caller_module_id,
        seed.caller_source_sha256,
        seed.callee_module_id,
        seed.callee_source_sha256,
    )
    if seed.seed_id != expected_id:
        return (
            f"InterproceduralReturnTaintSeed seed_id does not match computed digest: "
            f"expected {expected_id!r}, got {seed.seed_id!r}."
        )
    return None
