"""Language-neutral CFG edge kinds for the initial verifier slice."""

from enum import StrEnum


class CFGEdgeKind(StrEnum):
    """Control-transfer meaning of one directed CFG edge.

    `EXCEPT` is the transfer taken when a statement inside a `try` body raises
    and a handler is offered the exception. It is distinct from `RAISE`, which
    leaves the function: an `EXCEPT` edge targets the handler-match condition,
    and its source may be any node, because any statement may raise.
    """

    NORMAL = "normal"
    TRUE = "true"
    FALSE = "false"
    ITERATE = "iterate"
    EXHAUSTED = "exhausted"
    BREAK = "break"
    CONTINUE = "continue"
    RETURN = "return"
    RAISE = "raise"
    EXCEPT = "except"
