"""Parse the bounded machine-readable Cosign version contract."""

import json
import re
from typing import cast

from .image_signature_error import ImageSignatureError


def parse_cosign_version(stdout: str) -> tuple[int, int, int]:
    """Return a semantic version triple from `cosign version --json`."""

    try:
        decoded: object = json.loads(stdout)
    except json.JSONDecodeError as error:
        raise ImageSignatureError(
            "Cosign returned malformed version provenance."
        ) from error
    if not isinstance(decoded, dict):
        raise ImageSignatureError("Cosign returned malformed version provenance.")
    document = cast(dict[str, object], decoded)
    raw_version = next(
        (
            document[key]
            for key in ("gitVersion", "git_version", "version")
            if isinstance(document.get(key), str)
        ),
        None,
    )
    if not isinstance(raw_version, str):
        raise ImageSignatureError("Cosign omitted its semantic version provenance.")
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?", raw_version)
    if match is None:
        raise ImageSignatureError("Cosign returned an unsupported version format.")
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch)
