"""Stable schema identity and hard budgets for the benchmark evidence block.

The budgets exist because this block is the only report surface that
serializes deep engine internals. Every collection is truncated rather than
allowed to grow unbounded, and every truncation is reported explicitly in
the emitted payload (never silently dropped), so a scorer can tell an empty
list from a clipped one.
"""

from typing import Final

from core_engine.verifiers.contracts.finding_limits import (
    MAX_FINDING_TARGET_PATH_PARTS,
)

BENCHMARK_EVIDENCE_SCHEMA_VERSION: Final[str] = "aegis.benchmark-evidence.v1"
MAX_EVIDENCE_MODULES: Final[int] = 4_096
MAX_EVIDENCE_RULE_RESULTS: Final[int] = 16
MAX_EVIDENCE_CANDIDATE_EVALUATIONS: Final[int] = 4_096
MAX_EVIDENCE_FINDINGS: Final[int] = 256
MAX_EVIDENCE_COVERAGE_RESULTS: Final[int] = 4_096
MAX_EVIDENCE_GAPS_PER_MODULE: Final[int] = 256
MAX_EVIDENCE_LIMITATIONS: Final[int] = 512
MAX_EVIDENCE_EXCLUSIONS_PER_RULE: Final[int] = 512
MAX_EVIDENCE_STRING_CHARS: Final[int] = 512
# Matches MAX_FINDING_TARGET_PATH_PARTS upstream: a target path the engine
# accepts must serialize whole, never silently shortened to a name that
# looks like a different sink than the one actually analyzed.
MAX_EVIDENCE_TARGET_PATH_PARTS: Final[int] = MAX_FINDING_TARGET_PATH_PARTS
