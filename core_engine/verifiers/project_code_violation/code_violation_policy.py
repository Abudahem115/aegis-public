"""An explicit experimental prohibition, distinct from released taint selection."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class CodeViolationPolicy:
    policy_id: str
    policy_version: str
    cwe_id: str
    statement: str
    development_only: bool
