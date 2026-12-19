"""Kinds of local reaching definitions in the first data-flow slice."""

from enum import StrEnum


class DefinitionKind(StrEnum):
    """Runtime event that creates one local variable definition.

    `CONTAINER_MUTATION` is the one **weak** update: writing into a container
    changes what the name refers to without rebinding it, and it leaves every
    earlier definition of that name still reaching. Treating it as a strong
    update would let `values = [tainted()]` followed by `values.append('x')`
    read as clean, which is a clear the code does not support.

    `EXCEPTION_BINDING` is the name `except E as name` binds when its handler
    matches. It carries the raised exception, never a request value, so no
    taint fact attaches to it; a consumer that needs a value for it gets none
    and says so rather than guessing.
    """

    PARAMETER = "parameter"
    UNBOUND = "unbound"
    ASSIGNMENT = "assignment"
    AUGMENTED_ASSIGNMENT = "augmented_assignment"
    ITERATION_TARGET = "iteration_target"
    CONTAINER_MUTATION = "container_mutation"
    IMPORT = "import"
    EXCEPTION_BINDING = "exception_binding"
