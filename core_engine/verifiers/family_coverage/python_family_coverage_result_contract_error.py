"""Fail-closed validation for Python family coverage results."""

import re

from ...parsers import SourceSpan
from ...parsers.source_span_is_within import source_span_is_within
from .constants import (
    FAMILY_COVERAGE_SCHEMA_VERSION,
    MAX_FAMILY_COVERAGE_GAPS_PER_MODULE,
    MAX_FAMILY_COVERAGE_TEXT_LENGTH,
    PYTHON_312_FAMILY_COVERAGE_PROFILE_ID,
    PYTHON_312_FAMILY_COVERAGE_PROFILE_VERSION,
)
from .family_coverage_gap import FamilyCoverageGap
from .family_coverage_gap_id import family_coverage_gap_id
from .family_coverage_gap_order_key import family_coverage_gap_order_key
from .python_family_coverage_result import PythonFamilyCoverageResult
from .python_family_coverage_result_id import python_family_coverage_result_id


def python_family_coverage_result_contract_error(value: object) -> str | None:
    """Return the first malformed provenance, gap, ordering, or identity field."""

    if not isinstance(value, PythonFamilyCoverageResult):
        return f"Expected PythonFamilyCoverageResult, got {type(value).__name__}."
    if (
        not isinstance(value.result_schema_version, str)
        or not isinstance(value.result_id, str)
        or not isinstance(value.profile_id, str)
        or not isinstance(value.profile_version, str)
        or not isinstance(value.module_id, str)
        or not isinstance(value.path, str)
        or not isinstance(value.source_sha256, str)
        or value.result_schema_version != FAMILY_COVERAGE_SCHEMA_VERSION
        or re.fullmatch(r"family-coverage:[0-9a-f]{64}", value.result_id) is None
        or value.profile_id != PYTHON_312_FAMILY_COVERAGE_PROFILE_ID
        or value.profile_version != PYTHON_312_FAMILY_COVERAGE_PROFILE_VERSION
        or not value.module_id
        or not value.path
        or re.fullmatch(r"[0-9a-f]{64}", value.source_sha256) is None
    ):
        return "Family coverage result identity or profile provenance is malformed."
    if (
        not isinstance(value.cwe_ids, tuple)
        or not value.cwe_ids
        or any(not isinstance(cwe_id, str) for cwe_id in value.cwe_ids)
        or value.cwe_ids != tuple(sorted(set(value.cwe_ids)))
        or any(
            cwe_id not in {
                "CWE-125",
                "CWE-22",
                "CWE-259",
                "CWE-330",
                "CWE-427",
                "CWE-457",
                "CWE-772",
                "CWE-78",
                "CWE-79",
                "CWE-89",
                "CWE-94",
            }
            for cwe_id in value.cwe_ids
        )
    ):
        return "Family coverage result CWE scope is malformed."
    if (
        not isinstance(value.gaps, tuple)
        or len(value.gaps) > MAX_FAMILY_COVERAGE_GAPS_PER_MODULE
        or any(not isinstance(gap, FamilyCoverageGap) for gap in value.gaps)
    ):
        return "Family coverage gaps must be a bounded tuple of gap records."
    for gap in value.gaps:
        if (
            not isinstance(gap.gap_id, str)
            or not isinstance(gap.cwe_id, str)
            or not isinstance(gap.module_id, str)
            or not isinstance(gap.reason_code, str)
            or not isinstance(gap.detail, str)
            or re.fullmatch(r"family-gap:[0-9a-f]{64}", gap.gap_id) is None
            or gap.cwe_id not in value.cwe_ids
            or gap.module_id != value.module_id
            or not gap.reason_code
            or len(gap.reason_code) > 80
            or not isinstance(gap.sample_span, SourceSpan)
            or not source_span_is_within(gap.sample_span, gap.sample_span)
            or isinstance(gap.occurrence_count, bool)
            or not isinstance(gap.occurrence_count, int)
            or gap.occurrence_count < 1
            or not gap.detail
            or len(gap.detail) > MAX_FAMILY_COVERAGE_TEXT_LENGTH
            or (
                gap.sample_target_path is not None
                and (
                    not isinstance(gap.sample_target_path, tuple)
                    or not gap.sample_target_path
                    or any(
                        not isinstance(part, str) or not part
                        for part in gap.sample_target_path
                    )
                )
            )
        ):
            return "Family coverage result contains a malformed gap."
        if gap.gap_id != family_coverage_gap_id(
            gap.cwe_id,
            gap.module_id,
            gap.reason_code,
            gap.sample_span,
            gap.sample_target_path,
            gap.occurrence_count,
            gap.detail,
        ):
            return "Family coverage gap identity is inconsistent."
    if (
        value.gaps != tuple(sorted(value.gaps, key=family_coverage_gap_order_key))
        or len({gap.gap_id for gap in value.gaps}) != len(value.gaps)
    ):
        return "Family coverage gaps are not unique and ordered."
    if value.result_id != python_family_coverage_result_id(
        value.result_schema_version,
        value.profile_id,
        value.profile_version,
        value.module_id,
        value.path,
        value.source_sha256,
        value.cwe_ids,
        value.gaps,
    ):
        return "Family coverage result identity is inconsistent."
    return None
