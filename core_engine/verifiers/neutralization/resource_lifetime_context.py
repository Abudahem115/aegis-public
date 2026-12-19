"""Immutable context for a resource that must be released.

The ninth kind, and the only one whose question is about *time* rather than
about a value. Nothing reads this value and nothing produced it wrongly: an
open file handle is correct at the moment it is created and becomes a defect
only if the function ends without releasing it.

The profile names the release discipline the claim is made against, because
"released" is not one property either: a handle closed on the happy path and
leaked on an exception is closed under one discipline and leaked under
another. This context is the first: released somewhere in the function that
acquired it.
"""

from dataclasses import dataclass

from ...parsers import LanguageId


@dataclass(frozen=True, slots=True)
class ResourceLifetimeContext:
    """Bind a release claim to one explicit lifetime profile."""

    context_schema_version: str
    context_id: str
    context_version: str
    language_id: LanguageId
    release_profile: str
