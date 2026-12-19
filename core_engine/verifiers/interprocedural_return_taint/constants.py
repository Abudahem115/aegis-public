"""Constants and limitations for interprocedural return taint bridge."""

INTERPROCEDURAL_RETURN_TAINT_SCHEMA_VERSION = "0.1.0"

INTERPROCEDURAL_RETURN_TAINT_LIMITATIONS: tuple[str, ...] = (
    "Explicit one-hop return value taint seeding from callee return expression to caller.",
    "Conservative fail-closed handling for exceptions, try/finally blocks, and generators.",
    "No recursive or cyclic multi-hop expansion within this milestone layer.",
)
