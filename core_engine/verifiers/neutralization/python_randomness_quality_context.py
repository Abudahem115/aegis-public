"""Canonical Python randomness-quality context constructor."""

from ...parsers import LanguageId
from .constants import RANDOMNESS_QUALITY_CONTEXT_SCHEMA_VERSION
from .randomness_quality_context import RandomnessQualityContext


def python_randomness_quality_context() -> RandomnessQualityContext:
    """Return the pinned Python generator-predictability context."""

    return RandomnessQualityContext(
        context_schema_version=RANDOMNESS_QUALITY_CONTEXT_SCHEMA_VERSION,
        context_id="aegis.python.randomness.module-level-random",
        context_version="1.0.0",
        language_id=LanguageId.PYTHON,
        generator_profile="cpython-3.12-random-mersenne-twister",
    )
