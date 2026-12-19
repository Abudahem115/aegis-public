"""Immutable context for a name that must be bound before it is read.

The tenth kind, and the only one whose question is about *definedness*. The
resource kind beside it asks whether something that exists is released; this
one asks whether something exists at all at the moment it is used.

The profile names the binding discipline the claim is made against, because
"bound" is not one property either. Bound on every path through the function's
control-flow graph is what this context means, and a `try` body that the
engine's CFG treats as always completing is bound under that graph and not
under a stricter one -- so the profile is part of the claim rather than
something a reader has to infer.
"""

from dataclasses import dataclass

from ...parsers import LanguageId


@dataclass(frozen=True, slots=True)
class VariableBindingContext:
    """Bind a definedness claim to one explicit binding profile."""

    context_schema_version: str
    context_id: str
    context_version: str
    language_id: LanguageId
    binding_profile: str
