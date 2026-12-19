"""Surface forms. Each varies ONE dimension so attribution stays clean."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Variant:
    """One rendering of a base vulnerability.

    `body` establishes the tainted value and must bind it to `v`. `sink_arg`
    is the expression handed to the sink. `wrap` says how the body and sink
    are placed relative to each other. `binding` says how the sink name is
    bound, and is deliberately independent of `wrap`: conflating the two is
    what put every composition, dataflow and binding sample at module scope,
    outside the engine's modeled envelope, so those axes measured the scope
    boundary instead of surface form.
    """

    variant_id: str
    dimension: str
    wrap: str
    body: str
    sink_arg: str
    note: str
    binding: str = "direct"


VARIANTS: tuple[Variant, ...] = (
    # -- dimension: where the source sits, and how far from the sink --
    Variant(
        "src-module-direct",
        "placement",
        "module",
        "v = input()",
        "v",
        "Module-level straight-line assignment, sink called directly.",
    ),
    Variant(
        "src-module-onehop",
        "placement",
        "one_hop",
        "v = input()",
        "v",
        "Module-level source, sink reached through one call.",
    ),
    Variant(
        "src-module-twohop",
        "placement",
        "two_hops",
        "v = input()",
        "v",
        "Module-level source, sink reached through two calls.",
    ),
    Variant(
        "src-infunction",
        "placement",
        "same_function",
        "v = input()",
        "v",
        "Source and sink inside one function body.",
    ),
    Variant(
        "src-infunction-onehop",
        "placement",
        "in_fn_one_hop",
        "v = input()",
        "v",
        "Source inside a function, sink reached through one further call.",
    ),
    Variant(
        "src-call-site",
        "placement",
        "call_site",
        "",
        "input()",
        "Source appears directly as the call argument.",
    ),
    # -- dimension: how the command string is composed --
    Variant(
        "compose-concat",
        "composition",
        "same_function",
        "v = 'echo ' + input()",
        "v",
        "Command built by concatenating a literal prefix.",
    ),
    Variant(
        "compose-fstring",
        "composition",
        "same_function",
        "v = f'echo {input()}'",
        "v",
        "Command built by f-string interpolation, the idiomatic modern form.",
    ),
    Variant(
        "compose-percent",
        "composition",
        "same_function",
        "v = 'echo %s' % input()",
        "v",
        "Command built by percent formatting.",
    ),
    Variant(
        "compose-format",
        "composition",
        "same_function",
        "v = 'echo {}'.format(input())",
        "v",
        "Command built by str.format.",
    ),
    Variant(
        "compose-join",
        "composition",
        "same_function",
        "v = ' '.join(['echo', input()])",
        "v",
        "Command built by joining a list of parts.",
    ),
    # -- dimension: how the tainted value flows to the sink --
    Variant(
        "flow-reassign",
        "dataflow",
        "same_function",
        "a = input()\nb = a\nv = b",
        "v",
        "Value passes through a chain of straight-line assignments.",
    ),
    Variant(
        "flow-list",
        "dataflow",
        "same_function",
        "h = [input()]\nv = h[0]",
        "v",
        "Value passes through a list element.",
    ),
    Variant(
        "flow-dict",
        "dataflow",
        "same_function",
        "d = {}\nd['k'] = input()\nv = d['k']",
        "v",
        "Value passes through a dict entry.",
    ),
    Variant(
        "flow-tuple",
        "dataflow",
        "same_function",
        "v, _unused = input(), 'literal'",
        "v",
        "Value arrives through tuple unpacking.",
    ),
    Variant(
        "flow-branch",
        "dataflow",
        "same_function",
        "import sys\nif len(sys.argv) > 1:\n    v = input()\nelse:\n    v = input()",
        "v",
        "Both branches assign taint, so every feasible path is tainted.",
    ),
    Variant(
        "flow-loop",
        "dataflow",
        "same_function",
        "v = 'safe'\nfor _ in range(2):\n    v = input()",
        "v",
        "Value is rebound inside a loop.",
    ),
    Variant(
        "flow-try",
        "dataflow",
        "same_function",
        "v = 'safe'\ntry:\n    v = input()\nexcept EOFError:\n    v = 'safe'",
        "v",
        "Value is assigned inside a try block.",
    ),
    Variant(
        "flow-str",
        "dataflow",
        "same_function",
        "v = str(input())",
        "v",
        "Value passes through an identity-preserving str() call.",
    ),
    # -- dimension: how the sink name is bound at the call site --
    Variant(
        "bind-alias",
        "binding",
        "same_function",
        "v = input()",
        "v",
        "Sink reached through an aliased module import.",
        binding="alias",
    ),
    Variant(
        "bind-fromimport",
        "binding",
        "same_function",
        "v = input()",
        "v",
        "Sink rebound to a bare name by a from-import.",
        binding="fromimport",
    ),
)
