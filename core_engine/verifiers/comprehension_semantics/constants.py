"""Constants for comprehension semantics layer."""

COMPREHENSION_SEMANTICS_SCHEMA_VERSION = "0.1.0"

COMPREHENSION_SEMANTICS_LIMITATIONS = (
    "Comprehensions are modeled for scope isolation and direct value dependency.",
    "Filter path conditions and nested comprehension layers are conservatively marked partial.",
    "No element-index heap simulation is performed.",
)
