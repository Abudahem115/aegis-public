"""Public exception-raising validation for RuleManifest."""

from ...exceptions import VerifierContractError
from .rule_manifest import RuleManifest
from .rule_manifest_contract_error import rule_manifest_contract_error


def validate_rule_manifest(manifest: RuleManifest) -> None:
    """Reject a malformed or forged rule manifest before registration."""

    error = rule_manifest_contract_error(manifest)
    if error is not None:
        raise VerifierContractError("Invalid verifier rule manifest.", error)
