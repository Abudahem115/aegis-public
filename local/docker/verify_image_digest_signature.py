"""Offline Cosign v3 bundle verification for one exact image digest string."""

import os
import subprocess  # nosec B404
import tempfile
from collections.abc import Callable

from .constants import (
    COSIGN_VERIFY_TIMEOUT_SECONDS,
    MAX_COSIGN_DETAIL_CHARS,
    MAXIMUM_COSIGN_MAJOR_VERSION,
    MINIMUM_COSIGN_VERSION,
)
from .image_signature_error import ImageSignatureError
from .parse_cosign_version import parse_cosign_version


def verify_image_digest_signature(
    image_digest: str,
    public_key_path: str,
    signature_path: str,
    *,
    cosign_executable: str = "cosign",
    process_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> None:
    """Raise unless a supported Cosign verifies the digest's Sigstore bundle."""

    if not isinstance(image_digest, str) or not image_digest.strip():
        raise ImageSignatureError("The image digest to verify must be non-empty text.")
    try:
        version_result = process_runner(
            [cosign_executable, "version", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=COSIGN_VERIFY_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ImageSignatureError(
            "The Cosign verifier version could not be established.",
            type(error).__name__,
        ) from error
    if version_result.returncode != 0:
        detail = (version_result.stderr or version_result.stdout)[
            :MAX_COSIGN_DETAIL_CHARS
        ]
        raise ImageSignatureError(
            "The Cosign verifier version could not be established.", detail
        )
    version = parse_cosign_version(version_result.stdout)
    if version < MINIMUM_COSIGN_VERSION or version[0] > MAXIMUM_COSIGN_MAJOR_VERSION:
        raise ImageSignatureError(
            "The Cosign verifier version is outside the qualified range.",
            (
                f"Required: >= {'.'.join(map(str, MINIMUM_COSIGN_VERSION))} "
                f"and < {MAXIMUM_COSIGN_MAJOR_VERSION + 1}.0.0; "
                f"received: {'.'.join(map(str, version))}."
            ),
        )
    descriptor, blob_path = tempfile.mkstemp(suffix=".digest", text=True)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(image_digest)
        try:
            completed = process_runner(
                [
                    cosign_executable,
                    "verify-blob",
                    "--key",
                    public_key_path,
                    "--bundle",
                    signature_path,
                    "--insecure-ignore-tlog",
                    blob_path,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=COSIGN_VERIFY_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise ImageSignatureError(
                "The image digest signature could not be verified.",
                type(error).__name__,
            ) from error
    finally:
        os.unlink(blob_path)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout)[:MAX_COSIGN_DETAIL_CHARS]
        raise ImageSignatureError(
            "The image digest signature failed verification.",
            detail,
        )
