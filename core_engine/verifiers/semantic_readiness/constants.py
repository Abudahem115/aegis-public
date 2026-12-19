"""Constants for semantic readiness layer."""

SEMANTIC_READINESS_SCHEMA_VERSION = "0.1.0"

SEMANTIC_READINESS_LIMITATIONS = (
    "Semantic readiness aggregates exception, dynamic, comprehension, and literal location visibility.",
    "Functions with unmodeled constructs carry explicit typed uncertainty reasons into interprocedural layers.",
    "Semantic readiness is evaluated at function definition granularity to avoid module-wide contamination.",
)

SEMANTIC_COMPONENT_VERSIONS = (
    "exception_semantics:0.1.0",
    "dynamic_semantics:0.1.0",
    "comprehension_semantics:0.1.0",
    "literal_location_semantics:0.1.0",
)
