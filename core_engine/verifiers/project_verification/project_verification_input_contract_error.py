"""Fail-closed contract verification for ProjectVerificationInput."""

import re

from ...parsers import LanguageId
from .constants import PROJECT_VERIFICATION_SCHEMA_VERSION
from .limits import MAX_MODULES_PER_PROJECT_INPUT
from .project_verification_input import ProjectVerificationInput
from .project_verification_input_id import project_verification_input_id
from .project_verification_input_module import ProjectVerificationInputModule
from .project_verification_input_module_order_key import (
    project_verification_input_module_order_key,
)


def project_verification_input_contract_error(
    value: ProjectVerificationInput,
) -> str | None:
    """Validate ProjectVerificationInput invariants."""

    if not isinstance(value, ProjectVerificationInput):
        return f"Expected ProjectVerificationInput, got {type(value).__name__}."
    if value.input_schema_version != PROJECT_VERIFICATION_SCHEMA_VERSION:
        return (
            "ProjectVerificationInput.input_schema_version must be "
            f"'{PROJECT_VERIFICATION_SCHEMA_VERSION}'."
        )
    if not isinstance(value.language_id, LanguageId):
        return "ProjectVerificationInput.language_id must be a LanguageId member."
    if (
        not isinstance(value.modules, tuple)
        or not value.modules
        or len(value.modules) > MAX_MODULES_PER_PROJECT_INPUT
        or any(not isinstance(m, ProjectVerificationInputModule) for m in value.modules)
    ):
        return "ProjectVerificationInput.modules must be a non-empty bounded tuple."
    for m in value.modules:
        if not isinstance(m.module_id, str) or not m.module_id:
            return (
                "ProjectVerificationInputModule.module_id must be a non-empty string."
            )
        if (
            not isinstance(m.source_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", m.source_sha256) is None
        ):
            return (
                "ProjectVerificationInputModule.source_sha256 must be a "
                "64-character SHA-256 hex string."
            )
    sorted_modules = tuple(
        sorted(value.modules, key=project_verification_input_module_order_key)
    )
    if value.modules != sorted_modules:
        return "ProjectVerificationInput.modules must be explicitly ordered."
    module_ids = tuple(m.module_id for m in value.modules)
    if len(module_ids) != len(set(module_ids)):
        return "ProjectVerificationInput.modules must not contain duplicate module_id."

    expected_id = project_verification_input_id(
        value.input_schema_version, value.language_id, value.modules
    )
    if value.input_id != expected_id:
        return (
            f"ProjectVerificationInput.input_id mismatch: "
            f"expected '{expected_id}', got '{value.input_id!r}'."
        )

    return None
