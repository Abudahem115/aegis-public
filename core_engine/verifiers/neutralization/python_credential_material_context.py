"""Canonical Python credential-material context constructor."""

from ...parsers import LanguageId
from .constants import CREDENTIAL_MATERIAL_CONTEXT_SCHEMA_VERSION
from .credential_material_context import CredentialMaterialContext


def python_credential_material_context() -> CredentialMaterialContext:
    """Return the pinned Python credential-provenance context."""

    return CredentialMaterialContext(
        context_schema_version=CREDENTIAL_MATERIAL_CONTEXT_SCHEMA_VERSION,
        context_id="aegis.python.credential.keyword-argument",
        context_version="1.0.0",
        language_id=LanguageId.PYTHON,
        provenance_profile="runtime-supplied-secret-material",
    )
