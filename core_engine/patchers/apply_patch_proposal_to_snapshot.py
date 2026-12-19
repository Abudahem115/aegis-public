"""Apply one validated proposal to an immutable in-memory source snapshot."""

import hashlib

from ..exceptions import PatcherContractError
from ..validation import FileSnapshot
from .contracts import (
    PatchProposal,
    patch_proposal_contract_error,
    patch_source_snapshot_contract_error,
)
from .patched_proposal_content import patched_proposal_content


def apply_patch_proposal_to_snapshot(proposal: PatchProposal) -> FileSnapshot:
    """Return the exact patched bytes without performing any filesystem write."""

    contract_error = patch_proposal_contract_error(proposal)
    if contract_error is not None:
        raise PatcherContractError(
            "Refusing to apply a malformed patch proposal.",
            contract_error,
        )
    content = patched_proposal_content(proposal)
    if content is None:
        raise PatcherContractError(
            "Patch proposal cannot be applied to its source snapshot.",
            "The replacement could not be encoded, or its required import "
            "cannot be inserted safely before the target span.",
        )
    text = content.decode("utf-8", errors="replace")
    snapshot = FileSnapshot(
        path=proposal.source_snapshot.path,
        content=content,
        size_bytes=len(content),
        non_empty_line_count=sum(1 for line in text.splitlines() if line.strip()),
        sha256=hashlib.sha256(content).hexdigest(),
    )
    snapshot_error = patch_source_snapshot_contract_error(snapshot)
    if snapshot_error is not None or snapshot.sha256 == proposal.source_sha256:
        raise PatcherContractError(
            "Patch proposal did not produce a distinct valid source snapshot.",
            snapshot_error or "Patched bytes are identical to the baseline bytes.",
        )
    return snapshot
