"""Contract error helper for ProjectMultiHopTaint."""

from .project_multi_hop_taint import ProjectMultiHopTaint
from .project_multi_hop_taint_contract_checker import (
    project_multi_hop_taint_contract_checker,
)


def project_multi_hop_taint_contract_error(
    project_multi_hop: ProjectMultiHopTaint,
) -> str | None:
    """Validate ProjectMultiHopTaint against contract rules."""

    if not isinstance(project_multi_hop, ProjectMultiHopTaint):
        return "Object is not an instance of ProjectMultiHopTaint."

    return project_multi_hop_taint_contract_checker(project_multi_hop)
