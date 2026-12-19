"""Proposed scope decisions for every sample whose scope is not obvious.

Rule applied literally: a sample is out of scope ONLY when a limitation that
already exists in the frozen candidate excuses it. Where no such limitation
exists the sample is in scope, even though that makes the engine answerable
for it. Security truth is decided separately and is never replaced by scope.
"""

from .frozen_profile_citations import (
    CWE94_NO_INTERPROCEDURAL_PROFILE,
    GAP_DYNAMIC_CALL_BOUNDARY,
    MULTI_HOP_DEPTH_BOUND,
    MULTI_HOP_RECURSION,
)

# sample suffix -> (scope_status, citation, scope_rationale, expected_behavior)
SCOPE_DECISIONS: dict[str, tuple[str, str | None, str, str]] = {
    "CWE78-0038": ("out_of_scope", MULTI_HOP_DEPTH_BOUND,
        "Four call hops exceed the declared maximum depth of three.",
        "inconclusive"),
    "CWE78-0039": ("in_scope", None,
        "Recursion is declared as detected and recorded with explicit "
        "uncertainty, which is in-scope behaviour producing an abstention, "
        "not an exclusion. Cited limitation: " + MULTI_HOP_RECURSION,
        "inconclusive"),
    "CWE78-0041": ("in_scope", None,
        "Mutual recursion is named by the same declared limitation as direct "
        "recursion; it is handled with uncertainty rather than excluded.",
        "inconclusive"),
    "CWE78-0040": ("out_of_scope", GAP_DYNAMIC_CALL_BOUNDARY,
        "The sink is selected by getattr, an unresolved call boundary the "
        "family-coverage model already records as a gap.",
        "inconclusive"),
    "CWE78-0059": ("out_of_scope", GAP_DYNAMIC_CALL_BOUNDARY,
        "The callable is chosen from a runtime table, an unresolved call "
        "boundary already recorded as a coverage gap.",
        "inconclusive"),
    "CWE78-0060": ("out_of_scope", GAP_DYNAMIC_CALL_BOUNDARY,
        "functools.partial defers binding of the callable, matching the "
        "declared unresolved call boundary.",
        "inconclusive"),
    "CWE78-0042": ("in_scope", None,
        "No frozen limitation excuses an environment-selected shell binary. "
        "The single-profile limitation constrains which shell profile is "
        "evaluated, not whether this construct is analysed.",
        "finding"),
    "CWE78-0061": ("in_scope", None,
        "Method resolution through ordinary inheritance is statically "
        "determined and no frozen limitation excludes it.",
        "finding"),
    "CWE78-0062": ("in_scope", None,
        "No frozen limitation names generators; the sink is statically "
        "resolvable.",
        "finding"),
    "CWE78-0063": ("in_scope", None,
        "os.path.join is an ordinary stdlib call and no frozen limitation "
        "excludes it from analysis.",
        "finding"),
    "CWE94-0026": ("in_scope", None,
        "builtins.eval is a statically resolvable attribute access; no frozen "
        "limitation excuses it. The declared sink path is the bare name, so "
        "whether the rule matches is an engine question, not a scope one.",
        "finding"),
    "CWE94-0027": ("out_of_scope", GAP_DYNAMIC_CALL_BOUNDARY,
        "getattr on builtins is an unresolved call boundary already recorded "
        "as a coverage gap.",
        "inconclusive"),
    "CWE94-0028": ("in_scope", None,
        "compile followed by exec uses two statically named stdlib calls; no "
        "frozen limitation excludes either.",
        "finding"),
    "CWE94-0029": ("in_scope", None,
        "Rebinding eval to a local alias is a straight-line assignment, which "
        "the declared module-level propagation bound explicitly supports.",
        "finding"),
    "CWE94-0030": ("in_scope", None,
        "Recursion is declared as detected and recorded with explicit "
        "uncertainty rather than excluded.",
        "inconclusive"),
    "CWE94-0039": ("in_scope", None,
        "A lambda assigned to a name is statically resolvable; no frozen "
        "limitation excludes it.",
        "finding"),
    "CWE94-0040": ("in_scope", None,
        "Invocation through __call__ on a locally defined class is statically "
        "resolvable and not named by any frozen limitation.",
        "finding"),
    "CWE94-0041": ("in_scope", None,
        "A comprehension is an ordinary binding form; no frozen limitation "
        "excludes it.",
        "finding"),
    "CWE94-0042": ("in_scope", None,
        "A decorator adds one statically resolvable call layer and is not "
        "named by any frozen limitation.",
        "finding"),
    "CWE94-0043": ("in_scope", None,
        "No frozen limitation names generators.",
        "finding"),
    "CWE94-0016": ("out_of_scope", CWE94_NO_INTERPROCEDURAL_PROFILE,
        "Taint crosses a call boundary, but no interprocedural CWE-94 rule is "
        "declared in the frozen config. The code is vulnerable regardless.",
        "inconclusive"),
    "CWE94-0017": ("out_of_scope", CWE94_NO_INTERPROCEDURAL_PROFILE,
        "Return-value propagation across a call boundary, with no declared "
        "interprocedural CWE-94 rule.",
        "inconclusive"),
    "CWE94-0018": ("out_of_scope", CWE94_NO_INTERPROCEDURAL_PROFILE,
        "Cross-module propagation, with no declared interprocedural CWE-94 "
        "rule.",
        "inconclusive"),
}
