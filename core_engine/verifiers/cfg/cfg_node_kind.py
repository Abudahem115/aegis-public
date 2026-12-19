"""Language-neutral CFG node kinds for the initial verifier slice."""

from enum import StrEnum


class CFGNodeKind(StrEnum):
    """Semantic role of one immutable control-flow node."""

    ENTRY = "entry"
    EXIT = "exit"
    ITERATOR_INIT = "iterator_init"
    ITERATOR_NEXT = "iterator_next"
    STATEMENT = "statement"
    CALL = "call"
    CONDITION = "condition"
    EXCEPT_DISPATCH = "except_dispatch"
    BREAK = "break"
    CONTINUE = "continue"
    RETURN = "return"
    RAISE = "raise"
    UNSUPPORTED = "unsupported"
