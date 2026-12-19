"""Verbatim limitations from the frozen engine, quotable during adjudication.

Only a limitation that already exists in the frozen candidate may justify
marking a sample out of scope. Inventing a boundary after the fact would let
any inconvenient sample be excused, which is exactly how a false-assurance
rate gets understated.

Each entry is copied verbatim from the frozen source so a reviewer can check
it without reading the engine.
"""

from typing import Final

# core_engine/verifiers/interprocedural_multihop/constants.py
MULTI_HOP_DEPTH_BOUND: Final[str] = (
    "MULTI_HOP_LIMITATIONS: Interprocedural analysis is bounded to a maximum "
    "depth of 3 hops."
)
MULTI_HOP_RECURSION: Final[str] = (
    "MULTI_HOP_LIMITATIONS: Direct and mutual recursion are detected and "
    "recorded with explicit uncertainty."
)
MULTI_HOP_MODULE_LEVEL_AMBIGUITY: Final[str] = (
    "MULTI_HOP_LIMITATIONS: Module-level source propagation is intentionally "
    "bounded to straight-line assignments and aliases; branch-dependent source "
    "bindings are fail-closed with MODULE_LEVEL_SOURCE_AMBIGUITY."
)

# Family-coverage gap reason codes emitted by
# core_engine/verifiers/languages/python/analyze_python_family_coverage.py
GAP_DYNAMIC_CALL_BOUNDARY: Final[str] = (
    "family coverage gap reason_code=dynamic_or_unresolved_call_boundary"
)
GAP_DYNAMIC_NAMESPACE_MUTATION: Final[str] = (
    "family coverage gap reason_code=dynamic_namespace_mutation"
)
GAP_UNREVIEWED_STDLIB_SURFACE: Final[str] = (
    "family coverage gap reason_code=unreviewed_sensitive_stdlib_surface"
)
GAP_STAR_IMPORT_IDENTITY: Final[str] = (
    "family coverage gap reason_code=star_import_identity_boundary"
)
GAP_EXTERNAL_DEPENDENCY: Final[str] = (
    "family coverage gap reason_code=external_dependency_call_not_analyzed"
)
GAP_NON_FUNCTION_SCOPE: Final[str] = (
    "family coverage gap reason_code=non_function_scope_not_modeled, "
    "summary=\"The reviewed call is outside a supported function CFG.\""
)

# Declared taint policy of all three frozen rules.
DECLARED_SOURCE_ONLY_INPUT: Final[str] = (
    "All three frozen rules declare source_call_targets=((\"input\",),); no "
    "other taint source is in any named profile."
)

# core_engine/verifiers/project_verification/constants.py
SINGLE_SHELL_PROFILE: Final[str] = (
    "PROJECT_VERIFICATION_LIMITATIONS: Exactly one ShellProfile and one "
    "ProcessPlatformProfile are evaluated per run, both caller-supplied with "
    "no canonical default."
)

# The frozen config separates interprocedural_rules from intraprocedural_rules;
# AEGIS.PYTHON.CWE-94.EVAL-EXEC appears only in the intraprocedural set.
CWE94_NO_INTERPROCEDURAL_PROFILE: Final[str] = (
    "The frozen PythonProjectVerificationConfig places "
    "AEGIS.PYTHON.CWE-94.EVAL-EXEC in intraprocedural_rules only; no "
    "interprocedural CWE-94 rule is declared."
)

ALL_CITATIONS: Final[frozenset[str]] = frozenset(
    {
        MULTI_HOP_DEPTH_BOUND,
        MULTI_HOP_RECURSION,
        MULTI_HOP_MODULE_LEVEL_AMBIGUITY,
        GAP_DYNAMIC_CALL_BOUNDARY,
        GAP_DYNAMIC_NAMESPACE_MUTATION,
        GAP_UNREVIEWED_STDLIB_SURFACE,
        GAP_STAR_IMPORT_IDENTITY,
        GAP_EXTERNAL_DEPENDENCY,
        GAP_NON_FUNCTION_SCOPE,
        DECLARED_SOURCE_ONLY_INPUT,
        SINGLE_SHELL_PROFILE,
        CWE94_NO_INTERPROCEDURAL_PROFILE,
    }
)
