"""Resolve a binding that only some paths perform to one path for every program.

CWE-457 has no dangerous call and no dangerous value in it. The defect is an
*absence*: a name is read on a path where nothing ever bound it. An absence
cannot be a taint source, so what the parser resolves instead is the thing that
is present and is the reason the absence is possible -- an assignment that
happens inside a branch, a loop or a `try`, and therefore does not happen on
every path through the function.

That becomes `('<conditional-binding>', 'value')` at the span of the name being
bound, and the read of that name becomes the sink. The flow the engine then
records says "this read can see a binding that is conditional", which is a
statement about risk and not yet about a defect. The question that decides the
finding is the neutralization slice's, and it is the exact one: does the
function's own reaching-definitions solution also carry an entry-unbound
definition to this read.

Nesting is judged syntactically because it is a syntactic fact. `with` is
absent from the list: its body runs unless the context manager raises, which is
the same exception path a `try` models, and treating every `with` body as a
conditional binding would make a candidate of every resource-managed assignment
in the corpus for a path this analysis does not model anyway.

In C this weakness discloses whatever the memory held. In Python it raises
`UnboundLocalError`, so the consequence is a crash rather than a disclosure --
a smaller claim, and the one this engine makes.
"""

from typing import Final

PYTHON_CONDITIONAL_BINDING_HEAD: Final[str] = "<conditional-binding>"
PYTHON_CONDITIONAL_BINDING_TARGET: Final[tuple[str, ...]] = (
    PYTHON_CONDITIONAL_BINDING_HEAD,
    "value",
)

# Constructs whose body the interpreter may skip. An assignment under one of
# these is not performed on every path through the function, which is the
# whole of what this parser claims.
PYTHON_CONDITIONAL_BINDING_ANCESTORS: Final[frozenset[str]] = frozenset(
    {
        "case_clause",
        "elif_clause",
        "else_clause",
        "except_clause",
        "except_group_clause",
        "for_statement",
        "if_statement",
        "match_statement",
        "try_statement",
        "while_statement",
    }
)
