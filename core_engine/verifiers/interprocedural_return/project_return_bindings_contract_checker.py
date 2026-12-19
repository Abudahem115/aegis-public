from ...parsers import CallGraph
from ..interprocedural import InterproceduralModuleInput, call_graph_sha256
from .constants import INTERPROCEDURAL_RETURN_SCHEMA_VERSION
from .limits import (
    MAX_RETURN_BINDINGS_PER_PROJECT,
    MAX_RETURN_UNCERTAINTIES_PER_PROJECT,
)
from .project_return_bindings import ProjectReturnBindings
from .project_return_bindings_id import project_return_bindings_id
from .return_binding_contract_error import return_binding_contract_error
from .return_binding_order_key import return_binding_order_key
from .return_binding_uncertainty_contract_error import (
    return_binding_uncertainty_contract_error,
)
from .return_binding_uncertainty_order_key import (
    return_binding_uncertainty_order_key,
)


def project_return_bindings_contract_checker(
    result: ProjectReturnBindings,
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
) -> str | None:
    """Validate ProjectReturnBindings against graph and integrity invariants."""

    if result.schema_version != INTERPROCEDURAL_RETURN_SCHEMA_VERSION:
        return (
            f"Invalid schema version: expected {INTERPROCEDURAL_RETURN_SCHEMA_VERSION!r}, "
            f"got {result.schema_version!r}."
        )
    expected_cg_digest = call_graph_sha256(graph, inputs)
    if result.call_graph_digest != expected_cg_digest:
        return (
            f"Call graph digest mismatch: expected {expected_cg_digest!r}, "
            f"got {result.call_graph_digest!r}."
        )
    if len(result.bindings) > MAX_RETURN_BINDINGS_PER_PROJECT:
        return (
            f"Return bindings count {len(result.bindings)} exceeds limit "
            f"{MAX_RETURN_BINDINGS_PER_PROJECT}."
        )
    if len(result.uncertainties) > MAX_RETURN_UNCERTAINTIES_PER_PROJECT:
        return (
            f"Return uncertainties count {len(result.uncertainties)} exceeds limit "
            f"{MAX_RETURN_UNCERTAINTIES_PER_PROJECT}."
        )

    sorted_bindings = tuple(sorted(result.bindings, key=return_binding_order_key))
    if result.bindings != sorted_bindings:
        return "ProjectReturnBindings.bindings must be strictly sorted by order key."

    seen_binding_ids: set[str] = set()
    for b in result.bindings:
        err = return_binding_contract_error(b)
        if err is not None:
            return err
        if b.call_graph_digest != expected_cg_digest:
            return (
                "ReturnBinding call_graph_digest does not match project graph digest."
            )
        if b.binding_id in seen_binding_ids:
            return f"Duplicate ReturnBinding binding_id: {b.binding_id!r}."
        seen_binding_ids.add(b.binding_id)

    sorted_uncertainties = tuple(
        sorted(result.uncertainties, key=return_binding_uncertainty_order_key)
    )
    if result.uncertainties != sorted_uncertainties:
        return "ProjectReturnBindings.uncertainties must be strictly sorted."

    for u in result.uncertainties:
        err = return_binding_uncertainty_contract_error(u)
        if err is not None:
            return err

    expected_id = project_return_bindings_id(
        result.schema_version,
        result.call_graph_digest,
        result.bindings,
        result.uncertainties,
        result.completeness,
    )
    if result.bindings_id != expected_id:
        return (
            f"ProjectReturnBindings bindings_id does not match computed digest: "
            f"expected {expected_id!r}, got {result.bindings_id!r}."
        )
    return None
