"""Versioned bounds for Python CWE-family coverage accounting."""

from typing import Final

FAMILY_COVERAGE_SCHEMA_VERSION: Final[str] = "0.1.0"
PYTHON_312_FAMILY_COVERAGE_PROFILE_ID: Final[str] = (
    "aegis.python.3.12.top10-ai-families.family-coverage"
)
# 2.0.0 is a new identity, not a widening of the old one. The previous id
# named the two families it covered, and a fourth arriving makes that name
# a lie rather than an omission; the frozen RQ5 records keep naming
# `aegis.python.3.12.cwe-78-cwe-94.family-coverage@1.0.0`, which is what
# an identity change is for.
PYTHON_312_FAMILY_COVERAGE_PROFILE_VERSION: Final[str] = "2.8.0"
PYTHON_312_FAMILY_COVERAGE_PROFILE_SEMANTIC_DIGEST: Final[str] = (
    "0c5f37e6e69a9831230a2d18d3f2da7865b925368c683f66c10a5c9eabc1278c"
)
MAX_FAMILY_COVERAGE_GAPS_PER_MODULE: Final[int] = 64
MAX_FAMILY_COVERAGE_TEXT_LENGTH: Final[int] = 240
