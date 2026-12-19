"""The call paths this parser resolves rather than reads from a call.

Neither half of CWE-457 is a call either -- a binding a branch can skip is
a source and the read of that name is a sink -- and both sit on a bare
identifier, which is the one node a program cannot write as a call.

Three sinks in the top-ten families are not calls: a database cursor's
`execute` is one but under the author's own name, a store into imported module
state has no call in it, and neither does a route handler's `return`. Each is
recorded as a `CallReference` on a canonical path so a policy can declare it
and a recorded flow can name it.

They are collected here because more than one consumer has to tell them apart
from real calls -- the interprocedural mapper checks that every `call` node is
in the IR and every IR call is a `call` node, and a resolved path is neither.
The angle brackets in each head make them impossible for a program to collide
with.

`<db-cursor>` is absent: it is recorded at a real call site, so nothing has to
except it from a syntax check.
"""

from typing import Final

from .python_conditional_binding_target import (
    PYTHON_CONDITIONAL_BINDING_TARGET,
)
from .python_credential_argument_target import (
    PYTHON_CREDENTIAL_ARGUMENT_TARGET,
)
from .python_http_response_return_target import (
    PYTHON_HTTP_RESPONSE_RETURN_TARGET,
)
from .python_literal_string_target import PYTHON_LITERAL_STRING_TARGET
from .python_local_read_target import PYTHON_LOCAL_READ_TARGET
from .python_module_state_store_target import PYTHON_MODULE_STATE_STORE_TARGET
from .python_resource_binding_target import (
    PYTHON_RESOURCE_BINDING_TARGET,
)
from .python_sequence_index_targets import (
    PYTHON_INDEXED_READ_TARGET,
    PYTHON_SIZED_CONTAINER_TARGET,
)

PYTHON_SYNTHESIZED_CALL_TARGETS: Final[frozenset[tuple[str, ...]]] = frozenset(
    {
        PYTHON_MODULE_STATE_STORE_TARGET,
        PYTHON_HTTP_RESPONSE_RETURN_TARGET,
        PYTHON_CREDENTIAL_ARGUMENT_TARGET,
        PYTHON_LITERAL_STRING_TARGET,
        PYTHON_RESOURCE_BINDING_TARGET,
        PYTHON_CONDITIONAL_BINDING_TARGET,
        PYTHON_LOCAL_READ_TARGET,
        PYTHON_SIZED_CONTAINER_TARGET,
        PYTHON_INDEXED_READ_TARGET,
    }
)
