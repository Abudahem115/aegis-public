"""Load and verify the compiled Python grammar."""

from functools import cache

from tree_sitter import Language
from tree_sitter_python import language as python_language_capsule

from .verify_python_grammar_compatibility import verify_python_grammar_compatibility


@cache
def load_python_language() -> Language:
    """Return the process-cached grammar after fail-closed compatibility checks."""

    language = Language(python_language_capsule())
    verify_python_grammar_compatibility(language)
    return language
