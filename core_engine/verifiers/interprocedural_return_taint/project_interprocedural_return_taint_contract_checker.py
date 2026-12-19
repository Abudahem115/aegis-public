"""Contract checker for ProjectInterproceduralReturnTaint."""

from ...parsers import CallGraph
from ..interprocedural import InterproceduralModuleInput, call_graph_sha256
from ..taint import TaintPolicy, taint_policy_sha256
from .constants import INTERPROCEDURAL_RETURN_TAINT_SCHEMA_VERSION
from .interprocedural_return_taint_flow_contract_error import (
    interprocedural_return_taint_flow_contract_error,
)
from .interprocedural_return_taint_flow_order_key import (
    interprocedural_return_taint_flow_order_key,
)
from .interprocedural_return_taint_seed_contract_error import (
    interprocedural_return_taint_seed_contract_error,
)
from .interprocedural_return_taint_seed_order_key import (
    interprocedural_return_taint_seed_order_key,
)
from .interprocedural_return_taint_uncertainty_contract_error import (
    interprocedural_return_taint_uncertainty_contract_error,
)
from .interprocedural_return_taint_uncertainty_order_key import (
    interprocedural_return_taint_uncertainty_order_key,
)
from .limits import (
    MAX_RETURN_TAINT_FLOWS,
    MAX_RETURN_TAINT_SEEDS,
    MAX_RETURN_TAINT_UNCERTAINTIES,
)
from .project_interprocedural_return_taint import (
    ProjectInterproceduralReturnTaint,
)
from .project_interprocedural_return_taint_id import (
    project_interprocedural_return_taint_id,
)


def project_interprocedural_return_taint_contract_checker(
    result: ProjectInterproceduralReturnTaint,
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
    policy: TaintPolicy,
) -> str | None:
    """Validate ProjectInterproceduralReturnTaint against graph and policy invariants."""

    if result.schema_version != INTERPROCEDURAL_RETURN_TAINT_SCHEMA_VERSION:
        return (
            f"Invalid schema version: expected {INTERPROCEDURAL_RETURN_TAINT_SCHEMA_VERSION!r}, "
            f"got {result.schema_version!r}."
        )
    expected_cg_digest = call_graph_sha256(graph, inputs)
    if result.call_graph_digest != expected_cg_digest:
        return (
            f"Call graph digest mismatch: expected {expected_cg_digest!r}, "
            f"got {result.call_graph_digest!r}."
        )
    expected_pol_digest = taint_policy_sha256(policy)
    if result.policy_digest != expected_pol_digest:
        return (
            f"Policy digest mismatch: expected {expected_pol_digest!r}, "
            f"got {result.policy_digest!r}."
        )

    if len(result.seeds) > MAX_RETURN_TAINT_SEEDS:
        return f"Return taint seeds count {len(result.seeds)} exceeds {MAX_RETURN_TAINT_SEEDS}."
    if len(result.flows) > MAX_RETURN_TAINT_FLOWS:
        return f"Return taint flows count {len(result.flows)} exceeds {MAX_RETURN_TAINT_FLOWS}."
    if len(result.uncertainties) > MAX_RETURN_TAINT_UNCERTAINTIES:
        return f"Return taint uncertainties count {len(result.uncertainties)} exceeds {MAX_RETURN_TAINT_UNCERTAINTIES}."

    sorted_seeds = tuple(
        sorted(result.seeds, key=interprocedural_return_taint_seed_order_key)
    )
    if result.seeds != sorted_seeds:
        return "ProjectInterproceduralReturnTaint.seeds must be strictly sorted."

    seen_seed_ids: set[str] = set()
    for s in result.seeds:
        err = interprocedural_return_taint_seed_contract_error(s)
        if err is not None:
            return err
        if s.seed_id in seen_seed_ids:
            return f"Duplicate seed_id: {s.seed_id!r}."
        seen_seed_ids.add(s.seed_id)

    sorted_flows = tuple(
        sorted(result.flows, key=interprocedural_return_taint_flow_order_key)
    )
    if result.flows != sorted_flows:
        return "ProjectInterproceduralReturnTaint.flows must be strictly sorted."

    seen_flow_ids: set[str] = set()
    for f in result.flows:
        err = interprocedural_return_taint_flow_contract_error(f)
        if err is not None:
            return err
        if f.flow_id in seen_flow_ids:
            return f"Duplicate flow_id: {f.flow_id!r}."
        seen_flow_ids.add(f.flow_id)
        if f.seed_id not in seen_seed_ids:
            return f"Flow {f.flow_id!r} references unknown seed {f.seed_id!r}."

    sorted_uncertainties = tuple(
        sorted(
            result.uncertainties,
            key=interprocedural_return_taint_uncertainty_order_key,
        )
    )
    if result.uncertainties != sorted_uncertainties:
        return (
            "ProjectInterproceduralReturnTaint.uncertainties must be strictly sorted."
        )

    for u in result.uncertainties:
        err = interprocedural_return_taint_uncertainty_contract_error(u)
        if err is not None:
            return err

    expected_id = project_interprocedural_return_taint_id(
        result.schema_version,
        result.call_graph_digest,
        result.policy_digest,
        result.seeds,
        result.flows,
        result.uncertainties,
        result.completeness,
    )
    if result.result_id != expected_id:
        return (
            f"ProjectInterproceduralReturnTaint result_id mismatch: "
            f"expected {expected_id!r}, got {result.result_id!r}."
        )
    return None
