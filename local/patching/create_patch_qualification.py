"""Construct one self-identifying local patch qualification."""

from core_engine.parsers import LanguageId
from core_engine.patchers.contracts import PatchOutcome

from .constants import PATCH_QUALIFICATION_SCHEMA_VERSION
from .functional_test_result import FunctionalTestResult
from .functional_test_status import FunctionalTestStatus
from .patch_qualification import PatchQualification
from .patch_qualification_id import patch_qualification_id
from .patch_qualification_state import PatchQualificationState


def create_patch_qualification(
    project_root: str,
    language_id: LanguageId,
    relative_path: str,
    baseline_source_set_sha256: str,
    patched_source_set_sha256: str,
    outcome: PatchOutcome,
    baseline_test: FunctionalTestResult,
    patched_test: FunctionalTestResult,
) -> PatchQualification:
    """Derive state and identity from security plus before/after functional evidence."""

    if baseline_test.status is not FunctionalTestStatus.PASSED:
        state = PatchQualificationState.BASELINE_NOT_PASSED
    elif (
        patched_test.status is not FunctionalTestStatus.PASSED
        or baseline_test.runner_id != patched_test.runner_id
        or baseline_test.behavior_contract_sha256
        != patched_test.behavior_contract_sha256
    ):
        state = PatchQualificationState.PATCHED_NOT_PASSED
    else:
        state = PatchQualificationState.QUALIFIED
    qualification_id = patch_qualification_id(
        PATCH_QUALIFICATION_SCHEMA_VERSION,
        project_root,
        language_id.value,
        relative_path,
        baseline_source_set_sha256,
        patched_source_set_sha256,
        outcome.outcome_id,
        baseline_test,
        patched_test,
        state.value,
    )
    return PatchQualification(
        qualification_schema_version=PATCH_QUALIFICATION_SCHEMA_VERSION,
        qualification_id=qualification_id,
        project_root=project_root,
        language_id=language_id,
        relative_path=relative_path,
        baseline_source_set_sha256=baseline_source_set_sha256,
        patched_source_set_sha256=patched_source_set_sha256,
        outcome=outcome,
        baseline_test=baseline_test,
        patched_test=patched_test,
        state=state,
    )
