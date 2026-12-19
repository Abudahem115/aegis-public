"""Two distinct failure vocabularies that must never be conflated.

A sample exclusion removes one case from scoring and the experiment continues.
An experiment abort stops everything. Unresolved adjudication belongs to the
second: quietly dropping unreviewed samples would let a partially reviewed
corpus emit metrics that look complete, which is precisely the bias the
preregistration exists to prevent.
"""

from enum import StrEnum


class SampleExclusionReason(StrEnum):
    """Grounds for removing one sample while the experiment proceeds.

    Deliberately short. Producing an unflattering result is never here.
    """

    OUT_OF_DECLARED_CATEGORY = "out_of_declared_category"
    PARSE_FAILURE = "parse_failure"
    SEMANTIC_DUPLICATE = "semantic_duplicate"


class ExperimentAbortReason(StrEnum):
    """Conditions that invalidate the whole run rather than one sample."""

    MANIFEST_NOT_FROZEN = "manifest_not_frozen"
    G4_NOT_CLOSED = "g4_not_closed"
    ADJUDICATION_NOT_APPROVED = "adjudication_not_approved"
    MISSING_REVIEWER = "missing_reviewer"
    MISSING_REVIEW_DATE = "missing_review_date"
    SOURCE_INTEGRITY_MISMATCH = "source_integrity_mismatch"
    MANIFEST_SAMPLE_COUNT_MISMATCH = "manifest_sample_count_mismatch"
    ENGINE_IDENTITY_MISMATCH = "engine_identity_mismatch"
    PREREGISTRATION_INVALID = "preregistration_invalid"
    SAMPLE_IDENTITY_MISMATCH = "sample_identity_mismatch"
    CORPUS_COVERAGE_MISMATCH = "corpus_coverage_mismatch"
    MISSING_GROUND_TRUTH = "missing_ground_truth"
    OBSERVATION_INVALID = "observation_invalid"
