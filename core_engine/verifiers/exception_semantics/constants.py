"""Constants for exception semantics verifier layer."""

EXCEPTION_SEMANTICS_SCHEMA_VERSION = "0.1.0"

EXCEPTION_SEMANTICS_LIMITATIONS = (
    "Exception control flow transfer edges are not modeled in CFG schema 0.1.0.",
    "Dynamic and async exception contexts are conservatively marked partial.",
)
