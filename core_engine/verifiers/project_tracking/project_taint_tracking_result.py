"""Deterministic, source-bound result for the development tracking API."""

from dataclasses import dataclass

from ..project_verification.project_verification_input_module import (
    ProjectVerificationInputModule,
)
from .policy_taint_tracking_result import PolicyTaintTrackingResult


@dataclass(frozen=True, slots=True)
class ProjectTaintTrackingResult:
    """No Finding, solver status, or SAFE/PASS project verdict is implied here."""

    schema_version: str
    result_id: str
    call_graph_sha256: str
    modules: tuple[ProjectVerificationInputModule, ...]
    policies: tuple[PolicyTaintTrackingResult, ...]
    limitations: tuple[str, ...]
