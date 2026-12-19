"""Fail-closed validation for combined local patch qualification evidence."""

import os
from pathlib import Path, PurePosixPath

from core_engine.parsers import LanguageId
from core_engine.patchers.contracts import (
    patch_outcome_contract_error,
)
from core_engine.patchers.contracts.patch_outcome_state import PENDING_APPROVAL_STATES

from .constants import PATCH_QUALIFICATION_SCHEMA_VERSION
from .functional_test_phase import FunctionalTestPhase
from .functional_test_result_contract_error import (
    functional_test_result_contract_error,
)
from .functional_test_status import FunctionalTestStatus
from .patch_qualification import PatchQualification
from .patch_qualification_id import patch_qualification_id
from .patch_qualification_state import PatchQualificationState


def patch_qualification_contract_error(
    qualification: PatchQualification,
) -> str | None:
    """Return the first qualification ownership or state violation, if any."""

    if not isinstance(qualification, PatchQualification):
        return "Patch qualification has the wrong type."
    if qualification.qualification_schema_version != PATCH_QUALIFICATION_SCHEMA_VERSION:
        return "Patch qualification schema version is unsupported."
    if not Path(qualification.project_root).is_absolute():
        return "Patch qualification project root is not absolute."
    if not isinstance(qualification.language_id, LanguageId):
        return "Patch qualification language identity is unsupported."
    normalized = PurePosixPath(qualification.relative_path)
    if (
        not qualification.relative_path
        or normalized == PurePosixPath(".")
        or normalized.is_absolute()
        or ".." in normalized.parts
    ):
        return "Patch qualification relative path is unsafe."
    if any(
        len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        for value in (
            qualification.baseline_source_set_sha256,
            qualification.patched_source_set_sha256,
        )
    ):
        return "Patch qualification source-set digest is malformed."
    outcome_error = patch_outcome_contract_error(qualification.outcome)
    if outcome_error is not None:
        return f"Patch qualification owns an invalid outcome: {outcome_error}"
    if qualification.outcome.state not in PENDING_APPROVAL_STATES:
        return "Patch qualification outcome is not pending approval."
    baseline_error = functional_test_result_contract_error(qualification.baseline_test)
    if baseline_error is not None:
        return f"Baseline functional evidence is invalid: {baseline_error}"
    patched_error = functional_test_result_contract_error(qualification.patched_test)
    if patched_error is not None:
        return f"Patched functional evidence is invalid: {patched_error}"
    if qualification.baseline_test.phase is not FunctionalTestPhase.BASELINE:
        return "Baseline functional evidence has the wrong phase."
    if qualification.patched_test.phase is not FunctionalTestPhase.PATCHED:
        return "Patched functional evidence has the wrong phase."
    expected_state = (
        PatchQualificationState.BASELINE_NOT_PASSED
        if qualification.baseline_test.status is not FunctionalTestStatus.PASSED
        else (
            PatchQualificationState.PATCHED_NOT_PASSED
            if qualification.patched_test.status is not FunctionalTestStatus.PASSED
            else PatchQualificationState.QUALIFIED
        )
    )
    if qualification.state is not expected_state:
        return "Patch qualification state disagrees with its functional evidence."
    if qualification.state is PatchQualificationState.QUALIFIED and (
        qualification.baseline_test.image_id != qualification.patched_test.image_id
        or qualification.baseline_test.runner_id != qualification.patched_test.runner_id
        or qualification.baseline_test.behavior_contract_sha256
        != qualification.patched_test.behavior_contract_sha256
        or not qualification.baseline_test.image_id.startswith("sha256:")
    ):
        return "Qualified baseline and patched tests must use one image and behavior contract."
    expected_id = patch_qualification_id(
        qualification.qualification_schema_version,
        os.path.normcase(str(Path(qualification.project_root).resolve())),
        qualification.language_id.value,
        qualification.relative_path,
        qualification.baseline_source_set_sha256,
        qualification.patched_source_set_sha256,
        qualification.outcome.outcome_id,
        qualification.baseline_test,
        qualification.patched_test,
        qualification.state.value,
    )
    if qualification.qualification_id != expected_id:
        return "Patch qualification identity does not match its evidence."
    return None
