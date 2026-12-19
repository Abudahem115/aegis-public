"""Pin the CPython semantic-validation runtime."""

import sys

from ....exceptions import ParserVersionError


def validate_python_runtime_version() -> None:
    """Require Python 3.12 so semantic syntax results remain deterministic."""

    actual_version = sys.version_info[:2]
    if actual_version != (3, 12):
        raise ParserVersionError(
            "Python semantic-validation runtime version mismatch.",
            f"Expected 3.12, got {actual_version[0]}.{actual_version[1]}.",
        )
