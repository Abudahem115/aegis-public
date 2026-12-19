"""Immutable explicit registry for version-qualified verifier rules."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from ...exceptions import VerifierContractError
from .rule_manifest import RuleManifest
from .rule_reference import RuleReference


@dataclass(frozen=True, slots=True)
class RuleRegistry:
    """Defensively frozen mapping from exact rule references to manifests."""

    registry_schema_version: str
    registry_id: str
    manifests: Mapping[RuleReference, RuleManifest]

    def __post_init__(self) -> None:
        """Freeze a defensive copy and reject invalid direct construction."""

        if not isinstance(self.manifests, Mapping):
            raise VerifierContractError("RuleRegistry.manifests must be a mapping.")
        object.__setattr__(self, "manifests", MappingProxyType(dict(self.manifests)))
        from .rule_registry_contract_error import rule_registry_contract_error

        error = rule_registry_contract_error(self)
        if error is not None:
            raise VerifierContractError("Invalid verifier rule registry.", error)
