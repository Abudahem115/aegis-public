"""Deterministic ID generator for ProjectReturnBindings."""

from hashlib import sha256

from .return_binding import ReturnBinding
from .return_binding_completeness import ReturnBindingCompleteness
from .return_binding_uncertainty import ReturnBindingUncertainty


def project_return_bindings_id(
    schema_version: str,
    call_graph_digest: str,
    bindings: tuple[ReturnBinding, ...],
    uncertainties: tuple[ReturnBindingUncertainty, ...],
    completeness: ReturnBindingCompleteness,
) -> str:
    """Compute deterministic SHA-256 digest ID for ProjectReturnBindings."""

    binding_ids = ",".join(b.binding_id for b in bindings)
    uncertainty_strs = ",".join(
        f"{u.call_edge_id}:{u.callee_module_id}:{u.reason}" for u in uncertainties
    )
    payload = (
        f"{schema_version}:{call_graph_digest}:"
        f"bindings[{binding_ids}]:uncertainties[{uncertainty_strs}]:"
        f"{completeness.value}"
    )
    return sha256(payload.encode("utf-8")).hexdigest()
