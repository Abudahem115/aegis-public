"""Validator function raising VerifierContractError if ProjectMultiHopTaint violates contract rules."""

from ...exceptions import VerifierContractError
from .project_multi_hop_taint import ProjectMultiHopTaint
from .project_multi_hop_taint_contract_error import (
    project_multi_hop_taint_contract_error,
)


def validate_project_multi_hop_taint(
    project_multi_hop: ProjectMultiHopTaint,
) -> None:
    """Validate ProjectMultiHopTaint and raise VerifierContractError on violation."""

    err = project_multi_hop_taint_contract_error(project_multi_hop)
    if err is not None:
        raise VerifierContractError(
            "ProjectMultiHopTaint failed contract validation.",
            err,
        )
