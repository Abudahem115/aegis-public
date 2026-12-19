"""Stable project-configuration contract and hard ceilings."""

from typing import Final

from local.sandbox.constants import (
    DEFAULT_CPU_LIMIT_SECONDS,
    DEFAULT_MEMORY_LIMIT_BYTES,
    DEFAULT_WALL_TIMEOUT_SECONDS,
)

PROJECT_CONFIGURATION_FILE_NAME: Final[str] = "aegis.toml"
PROJECT_CONFIGURATION_SCHEMA_VERSION: Final[str] = "aegis.project/1.0.0"
PROJECT_CONFIGURATION_REPORT_SCHEMA_VERSION: Final[str] = (
    "aegis.cli.init-report/1.0.0"
)
MAX_PROJECT_CONFIGURATION_BYTES: Final[int] = 65_536
MIN_PROJECT_MEMORY_LIMIT_BYTES: Final[int] = 134_217_728
MIN_PROJECT_CPU_LIMIT_SECONDS: Final[int] = 1
MIN_PROJECT_WALL_TIMEOUT_SECONDS: Final[int] = 1

DEFAULT_PROJECT_CONFIGURATION_CONTENT: Final[bytes] = (
    b'# AEGis project analysis configuration.\n'
    b'# Repository configuration cannot select an engine image, disable rules,\n'
    b'# or weaken the caller-selected isolation boundary.\n'
    b'schema_version = "aegis.project/1.0.0"\n'
    b'\n'
    b'[analysis]\n'
    b'language = "python"\n'
    b'\n'
    b'[limits]\n'
    + f"wall_timeout_seconds = {int(DEFAULT_WALL_TIMEOUT_SECONDS)}\n".encode()
    + f"memory_limit_bytes = {DEFAULT_MEMORY_LIMIT_BYTES}\n".encode()
    + f"cpu_limit_seconds = {DEFAULT_CPU_LIMIT_SECONDS}\n".encode()
)
