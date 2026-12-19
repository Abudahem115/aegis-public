"""Fixed local patch qualification and Docker isolation policy."""

from typing import Final

FUNCTIONAL_TEST_RUNNER_ID: Final[str] = "aegis.python.unittest-discovery@1.0.0"
BEHAVIOR_EXAMPLE_RUNNER_ID: Final[str] = "aegis.python.behavior-examples@1.0.0"
PATCH_QUALIFICATION_SCHEMA_VERSION: Final[str] = "aegis.patch-qualification/1.1.0"
DEFAULT_FUNCTIONAL_TEST_IMAGE: Final[str] = "python:3.12-slim"
DEFAULT_FUNCTIONAL_TEST_TIMEOUT_SECONDS: Final[float] = 300.0
FUNCTIONAL_TEST_MEMORY_BYTES: Final[int] = 536_870_912
FUNCTIONAL_TEST_CPUS: Final[str] = "1.0"
FUNCTIONAL_TEST_PIDS_LIMIT: Final[int] = 128
FUNCTIONAL_TEST_TMPFS_BYTES: Final[int] = 67_108_864
MAX_FUNCTIONAL_DETAIL_CHARS: Final[int] = 512
