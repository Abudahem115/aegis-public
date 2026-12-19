"""Shared preflight entry point; implementations live one function per file.

The draft gate checks the complete pending-review state and structural
topology, not human adjudication or a claim of detection coverage.
"""

from .shared_checks._sha256 import _sha256
from .shared_checks.check_corpus_v2_is_unadjudicated import (
    check_corpus_v2_is_unadjudicated,
)
from .shared_checks.check_corpus_v2_matches_its_manifest import (
    check_corpus_v2_matches_its_manifest,
)
from .shared_checks.check_engine_is_frozen import check_engine_is_frozen
from .shared_checks.check_harness_drift_is_declared import (
    check_harness_drift_is_declared,
)
from .shared_checks.check_retained_v2_registration_documents import (
    check_retained_v2_registration_documents,
)
from .shared_checks.check_retained_v2_results_are_immutable import (
    check_retained_v2_results_are_immutable,
)
from .shared_checks.check_scored_results_are_immutable import (
    check_scored_results_are_immutable,
)
from .shared_checks.check_surface_topology import check_surface_topology
from .shared_checks.constants import (
    CORPUS_V2_ROOT,
    FROZEN_PREREGISTRATION_PATH,
    HARNESS_DRIFT_PATH,
    PIN_PATH,
)
from .shared_checks.main import main
from .shared_checks.run_all import CHECKS, run_all

# Compatibility only; the active check is named for topology, not "in scope".
check_surface_axes_stay_in_scope = check_surface_topology

__all__ = [
    "CHECKS",
    "CORPUS_V2_ROOT",
    "FROZEN_PREREGISTRATION_PATH",
    "HARNESS_DRIFT_PATH",
    "PIN_PATH",
    "_sha256",
    "check_corpus_v2_is_unadjudicated",
    "check_corpus_v2_matches_its_manifest",
    "check_engine_is_frozen",
    "check_harness_drift_is_declared",
    "check_retained_v2_registration_documents",
    "check_retained_v2_results_are_immutable",
    "check_scored_results_are_immutable",
    "check_surface_axes_stay_in_scope",
    "check_surface_topology",
    "main",
    "run_all",
]


class InvariantViolation(Exception):
    """Legacy exception name retained for callers."""


if __name__ == "__main__":
    raise SystemExit(main())
