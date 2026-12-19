"""Explicit draft-rendering vocabulary; none of these values adjudicate scope."""

ENTRY = "handle_request"
SINK_FN = "execute_command"
RELAY_FN = "forward_command"
RENDERER_REVISION = "2.1.0-draft"
VALID_WRAPS = frozenset(
    {
        "module",
        "call_site",
        "same_function",
        "one_hop",
        "two_hops",
        "in_fn_one_hop",
    }
)
MODULE_SCOPE_WRAPS = frozenset({"module", "call_site"})
SURFACE_DIMENSIONS = frozenset({"composition", "dataflow", "binding"})
PYTHON_COMPOSITION_BODIES = {
    "compose-concat": "v = '(' + input() + ')'",
    "compose-fstring": "v = f'({input()})'",
    "compose-percent": "v = '(%s)' % input()",
    "compose-format": "v = '({})'.format(input())",
    "compose-join": "v = ''.join(['(', input(), ')'])",
}
