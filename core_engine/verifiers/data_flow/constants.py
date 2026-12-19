"""Version identity for the initial reaching-definitions contract."""

DATA_FLOW_SCHEMA_VERSION = "0.1.0"

# Unsupported data-flow kinds that describe a *scope* rather than a value: the
# body of a nested function, class, lambda, comprehension or generator is
# analyzed as its own scope instead of as statements of the enclosing one.
#
# A function partial only for these has still had every one of its own
# statements analyzed, so a candidate in a *different*, complete function is
# not made uncertain by them. Every other unsupported kind -- a deleted name,
# an unresolved call boundary, a dynamic namespace -- is a claim about values
# and does make it uncertain.
NESTED_SCOPE_UNSUPPORTED_KINDS = frozenset(
    {
        "nested_function_binding",
        "nested_class_binding",
        "lambda_scope",
        "comprehension_scope",
        "generator_scope",
        "type_alias_binding",
    }
)
# What a *different* function's partiality is allowed to be, when this
# candidate's own function is complete in all three layers.
#
# `dynamic_namespace` is here and is not in the set above, because the two
# questions are different. Inside the candidate's own function an `eval` can
# bind the very names its flow reads, and that is a claim about values. In
# another function it cannot: Python gives one function's `eval` no way to
# write another function's locals, and a candidate's flow is function-local
# by construction -- a name it reads from an enclosing scope has no reaching
# definition inside it, and every consumer refuses a name it cannot resolve.
#
# What such an `eval` can still reach is a module global, which is the
# identity of an imported call target. That is not a value this flow carries,
# and it is already declared on every finding as
# `static_call_target_identity_abstraction`. Refusing the whole file for it
# silenced every finding in any module containing one `eval` -- which is most
# real applications, and was found by running the analyzer on an ordinary
# two-route Flask app rather than on a corpus of one-handler files.
OTHER_FUNCTION_TOLERATED_UNSUPPORTED_KINDS = NESTED_SCOPE_UNSUPPORTED_KINDS | {
    "dynamic_namespace",
}
# The taint layer restates a partial data flow rather than making a claim of
# its own, so it is accepted alongside the kinds above wherever the data flow's
# own reasons have already been checked.
TAINT_RESTATED_UNSUPPORTED_KIND = "upstream_data_flow_partial"
