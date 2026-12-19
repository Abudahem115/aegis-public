"""Fail-closed validation for Python credential-material contexts."""

from .credential_material_context import CredentialMaterialContext
from .python_credential_material_context import python_credential_material_context


def credential_material_context_contract_error(context: object) -> str | None:
    """Reject anything that is not the canonical Python credential context."""

    if not isinstance(context, CredentialMaterialContext):
        return f"Expected CredentialMaterialContext, got {type(context).__name__}."
    if context != python_credential_material_context():
        return "CredentialMaterialContext must equal the canonical Python profile."
    return None
