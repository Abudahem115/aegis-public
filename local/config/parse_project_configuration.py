"""Parse and validate the complete versioned TOML configuration."""

import tomllib
from typing import cast

from core_engine.parsers import LanguageId
from core_engine.validation import FileSnapshot
from local.sandbox.constants import (
    DEFAULT_CPU_LIMIT_SECONDS,
    DEFAULT_MEMORY_LIMIT_BYTES,
    DEFAULT_WALL_TIMEOUT_SECONDS,
)

from .constants import (
    MIN_PROJECT_CPU_LIMIT_SECONDS,
    MIN_PROJECT_MEMORY_LIMIT_BYTES,
    MIN_PROJECT_WALL_TIMEOUT_SECONDS,
    PROJECT_CONFIGURATION_SCHEMA_VERSION,
)
from .project_configuration import ProjectConfiguration
from .project_configuration_error import ProjectConfigurationError
from .project_configuration_source import ProjectConfigurationSource


def parse_project_configuration(snapshot: FileSnapshot) -> ProjectConfiguration:
    """Return configuration only when every table, key, type, and bound is exact."""

    try:
        text = snapshot.content.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ProjectConfigurationError(
            "Project configuration must be valid UTF-8.",
            f"Path: {snapshot.path}; byte offset: {error.start}.",
        ) from error
    try:
        decoded = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ProjectConfigurationError(
            "Project configuration is not valid TOML.",
            f"Path: {snapshot.path}; {error}.",
        ) from error
    document = cast(dict[str, object], decoded)
    expected_root_keys = {"schema_version", "analysis", "limits"}
    if set(document) != expected_root_keys:
        raise ProjectConfigurationError(
            "Project configuration root keys do not match the active schema.",
            (
                f"Expected: {sorted(expected_root_keys)}; "
                f"received: {sorted(document)}."
            ),
        )
    schema_version = document["schema_version"]
    if schema_version != PROJECT_CONFIGURATION_SCHEMA_VERSION:
        raise ProjectConfigurationError(
            "Project configuration schema version is unsupported.",
            (
                f"Expected: {PROJECT_CONFIGURATION_SCHEMA_VERSION}; "
                f"received: {schema_version!r}."
            ),
        )
    raw_analysis = document["analysis"]
    raw_limits = document["limits"]
    if not isinstance(raw_analysis, dict):
        raise ProjectConfigurationError(
            "The [analysis] table must contain exactly the language key."
        )
    analysis = cast(dict[str, object], raw_analysis)
    if set(analysis) != {"language"}:
        raise ProjectConfigurationError(
            "The [analysis] table must contain exactly the language key."
        )
    if not isinstance(raw_limits, dict):
        raise ProjectConfigurationError(
            "The [limits] table does not match the active schema."
        )
    limits = cast(dict[str, object], raw_limits)
    if set(limits) != {
        "wall_timeout_seconds",
        "memory_limit_bytes",
        "cpu_limit_seconds",
    }:
        raise ProjectConfigurationError(
            "The [limits] table does not match the active schema."
        )
    language = analysis["language"]
    if not isinstance(language, str):
        raise ProjectConfigurationError(
            "Project analysis language must be a string."
        )
    try:
        language_id = LanguageId(language)
    except ValueError as error:
        raise ProjectConfigurationError(
            "Project analysis language is not registered.",
            f"Requested language: {language!r}.",
        ) from error
    wall_timeout = limits["wall_timeout_seconds"]
    memory_limit = limits["memory_limit_bytes"]
    cpu_limit = limits["cpu_limit_seconds"]
    if (
        isinstance(wall_timeout, bool)
        or not isinstance(wall_timeout, int)
        or isinstance(memory_limit, bool)
        or not isinstance(memory_limit, int)
        or isinstance(cpu_limit, bool)
        or not isinstance(cpu_limit, int)
    ):
        raise ProjectConfigurationError(
            "Project resource limits must be TOML integers, not booleans or floats."
        )
    if not MIN_PROJECT_WALL_TIMEOUT_SECONDS <= wall_timeout <= int(
        DEFAULT_WALL_TIMEOUT_SECONDS
    ):
        raise ProjectConfigurationError(
            "Project wall timeout is outside the permitted reduction range.",
            (
                f"Expected {MIN_PROJECT_WALL_TIMEOUT_SECONDS} through "
                f"{int(DEFAULT_WALL_TIMEOUT_SECONDS)} seconds."
            ),
        )
    if not MIN_PROJECT_MEMORY_LIMIT_BYTES <= memory_limit <= DEFAULT_MEMORY_LIMIT_BYTES:
        raise ProjectConfigurationError(
            "Project memory limit is outside the permitted reduction range.",
            (
                f"Expected {MIN_PROJECT_MEMORY_LIMIT_BYTES} through "
                f"{DEFAULT_MEMORY_LIMIT_BYTES} bytes."
            ),
        )
    if not MIN_PROJECT_CPU_LIMIT_SECONDS <= cpu_limit <= DEFAULT_CPU_LIMIT_SECONDS:
        raise ProjectConfigurationError(
            "Project CPU limit is outside the permitted reduction range.",
            (
                f"Expected {MIN_PROJECT_CPU_LIMIT_SECONDS} through "
                f"{DEFAULT_CPU_LIMIT_SECONDS} seconds."
            ),
        )
    return ProjectConfiguration(
        schema_version=PROJECT_CONFIGURATION_SCHEMA_VERSION,
        language_id=language_id,
        wall_timeout_seconds=float(wall_timeout),
        memory_limit_bytes=memory_limit,
        cpu_limit_seconds=cpu_limit,
        source=ProjectConfigurationSource.PROJECT_FILE,
        path=snapshot.path,
        sha256=snapshot.sha256,
    )
