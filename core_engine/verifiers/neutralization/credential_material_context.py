"""Immutable context for a value used as authentication material.

The eighth reader, and the second that is not a runtime at all. Like randomness
quality, what decides this claim is not who interprets the value but where it
came from: a credential is unsafe when it is a constant in the source, and no
treatment applied afterwards changes that.

The profile names what a credential has to be to count as protected -- supplied
at run time from somewhere outside the source -- rather than an escaping
function, because there is none.
"""

from dataclasses import dataclass

from ...parsers import LanguageId


@dataclass(frozen=True, slots=True)
class CredentialMaterialContext:
    """Bind a credential claim to one explicit provenance profile."""

    context_schema_version: str
    context_id: str
    context_version: str
    language_id: LanguageId
    provenance_profile: str
