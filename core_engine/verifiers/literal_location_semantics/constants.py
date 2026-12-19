"""Constants for literal location semantics layer."""

LITERAL_LOCATION_SEMANTICS_SCHEMA_VERSION = "0.1.0"

LITERAL_LOCATION_SEMANTICS_LIMITATIONS = (
    "Literal locations are modeled for intra-procedural stable bases and static attributes/keys.",
    "Alias relationships, heap sharing, dynamic keys, and descriptors/properties are conservatively marked partial.",
    "Cross-function object mutation effects are not modeled.",
)
