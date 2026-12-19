"""Fail-closed verification of the Python Tree-sitter manifest."""

from importlib.metadata import version

from tree_sitter import LANGUAGE_VERSION, MIN_COMPATIBLE_LANGUAGE_VERSION, Language

from ....exceptions import GrammarABIError, ParserVersionError
from .constants import (
    PYTHON_GRAMMAR_ABI_VERSION,
    PYTHON_GRAMMAR_PACKAGE_VERSION,
    PYTHON_GRAMMAR_SEMANTIC_VERSION,
    TREE_SITTER_PACKAGE_VERSION,
)


def verify_python_grammar_compatibility(language: Language) -> None:
    """Require supported ABI range and the exact pinned parser manifest."""

    runtime_version = version("tree-sitter")
    grammar_package_version = version("tree-sitter-python")
    if runtime_version != TREE_SITTER_PACKAGE_VERSION:
        raise ParserVersionError(
            "Tree-sitter runtime version mismatch.",
            f"Expected {TREE_SITTER_PACKAGE_VERSION}, got {runtime_version}.",
        )
    if grammar_package_version != PYTHON_GRAMMAR_PACKAGE_VERSION:
        raise ParserVersionError(
            "Python grammar package version mismatch.",
            f"Expected {PYTHON_GRAMMAR_PACKAGE_VERSION}, got {grammar_package_version}.",
        )

    actual_abi = language.abi_version
    if not MIN_COMPATIBLE_LANGUAGE_VERSION <= actual_abi <= LANGUAGE_VERSION:
        raise GrammarABIError(
            "Python grammar ABI is outside the runtime compatibility range.",
            (
                f"Supported {MIN_COMPATIBLE_LANGUAGE_VERSION}..{LANGUAGE_VERSION}, "
                f"got {actual_abi}."
            ),
        )
    if actual_abi != PYTHON_GRAMMAR_ABI_VERSION:
        raise GrammarABIError(
            "Python grammar ABI does not match the pinned manifest.",
            f"Expected {PYTHON_GRAMMAR_ABI_VERSION}, got {actual_abi}.",
        )

    actual_semantic_version = language.semantic_version
    if actual_semantic_version != PYTHON_GRAMMAR_SEMANTIC_VERSION:
        raise ParserVersionError(
            "Python grammar semantic version mismatch.",
            (
                f"Expected {PYTHON_GRAMMAR_SEMANTIC_VERSION}, "
                f"got {actual_semantic_version}."
            ),
        )
