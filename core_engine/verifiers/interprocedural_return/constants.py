"""Constants for interprocedural return binding layer."""

from typing import Final

INTERPROCEDURAL_RETURN_SCHEMA_VERSION: Final[str] = "0.1.0"
INTERPROCEDURAL_RETURN_LIMITATIONS: Final[tuple[str, ...]] = (
    "Generators and async generators with yield are outside return value propagation.",
    "Return statements within try/finally or exception-sensitive blocks are marked partial.",
    "Only single-hop callee return to caller value binding is modeled in M14.",
    "Dynamic dispatch and unresolved call targets produce partial return bindings.",
)
