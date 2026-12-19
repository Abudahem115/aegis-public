"""Immutable local qualification binding security and functional evidence."""

from dataclasses import dataclass

from core_engine.parsers import LanguageId
from core_engine.patchers.contracts import PatchOutcome

from .functional_test_result import FunctionalTestResult
from .patch_qualification_state import PatchQualificationState


@dataclass(frozen=True, slots=True)
class PatchQualification:
    """Own the exact project, proposal, image, and before/after test outcomes."""

    qualification_schema_version: str
    qualification_id: str
    project_root: str
    language_id: LanguageId
    relative_path: str
    baseline_source_set_sha256: str
    patched_source_set_sha256: str
    outcome: PatchOutcome
    baseline_test: FunctionalTestResult
    patched_test: FunctionalTestResult
    state: PatchQualificationState
