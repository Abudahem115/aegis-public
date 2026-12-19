"""Opt-in benchmark evidence serialization.

Separate from local.cli deliberately: this package is the single reviewed
disclosure boundary between engine internals and a shareable artifact. Every
field it emits is named by hand, and nothing here is reachable from the
default report path.
"""

from .constants import BENCHMARK_EVIDENCE_SCHEMA_VERSION
from .project_verification_benchmark_evidence import (
    project_verification_benchmark_evidence,
)

__all__ = [
    "BENCHMARK_EVIDENCE_SCHEMA_VERSION",
    "project_verification_benchmark_evidence",
]
