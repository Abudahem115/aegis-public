"""Constants for dynamic semantics verifier layer."""

DYNAMIC_SEMANTICS_SCHEMA_VERSION = "0.1.0"

DYNAMIC_SEMANTICS_LIMITATIONS = (
    "Dynamic execution, dynamic imports, and unresolved reflection are conservatively marked partial.",
    "No runtime code execution or heuristic guessing is performed during static verification.",
)
