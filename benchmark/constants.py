"""Frozen identifiers and exclusion rules for the pilot benchmark harness.

This package is deliberately OUTSIDE core_engine/ and local/: the Dockerfile
copies only those two plus requirements/runtime.lock, so harness code cannot
change the engine content hash and cannot invalidate the frozen signed
candidate. Nothing here is ever executed inside the scan container.
"""

from typing import Final

OBSERVATION_SCHEMA_VERSION: Final[str] = "aegis.benchmark-observation/1.0.0"
SEMANTIC_PROJECTION_VERSION: Final[str] = "aegis.benchmark-projection/1.0.0"
PROTOCOL_VERSION: Final[str] = "0.2.0-pilot"

PROJECT_ROOT_PLACEHOLDER: Final[str] = "<PROJECT_ROOT>"

# Dotted paths dropped from the semantic projection, per protocol section 7.
# A `[]` segment maps over every element of a list. Each entry is justified;
# an unjustified exclusion is how a determinism claim gets quietly weakened.
EXCLUDED_PROJECTION_PATHS: Final[tuple[tuple[str, str], ...]] = (
    (
        "execution_environment.memory_measurement",
        "observational; protocol section 7 excludes the whole block",
    ),
    (
        "execution_environment.project_configuration.path",
        "absolute host path to aegis.toml",
    ),
    (
        "execution_environment.docker_endpoint",
        "host-specific Docker socket",
    ),
    (
        "execution_environment.image_reference",
        "mutable tag; image_id is the immutable identity and is retained",
    ),
    (
        "stages[].metrics.parse_cache",
        "cold/warm cache counters vary between identical runs",
    ),
)
