"""Immutable context for the predictability of a stored value.

The other four contexts name a *reader*: a shell, a Python interpreter, a
database driver, the filesystem. Each one gives a string a meaning, and a
neutralization claim is relative to that meaning.

This one breaks the pattern and the break is worth naming rather than hiding.
Nothing reads a session token and interprets it; what matters is what
**produced** it. A value drawn from a Mersenne Twister is guessable from a
handful of prior outputs no matter where it is later used, so the question the
profile pins is the quality of the generator, not the grammar of a consumer.
"""

from dataclasses import dataclass

from ...parsers import LanguageId


@dataclass(frozen=True, slots=True)
class RandomnessQualityContext:
    """Bind a predictability claim to one explicit generator profile."""

    context_schema_version: str
    context_id: str
    context_version: str
    language_id: LanguageId
    generator_profile: str
