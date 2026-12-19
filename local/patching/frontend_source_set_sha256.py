"""Canonical digest for every validated source snapshot in a front-end result."""

from hashlib import sha256

from local.cli.frontend_result import FrontendResult


def frontend_source_set_sha256(frontend: FrontendResult) -> str:
    """Bind ordered relative paths and immutable source digests without ambiguity."""

    digest = sha256()
    for relative_path, snapshot in zip(
        frontend.relative_paths,
        frontend.snapshots,
        strict=True,
    ):
        encoded_path = relative_path.encode("utf-8")
        encoded_sha = snapshot.sha256.encode("ascii")
        digest.update(len(encoded_path).to_bytes(8, "big"))
        digest.update(encoded_path)
        digest.update(len(encoded_sha).to_bytes(8, "big"))
        digest.update(encoded_sha)
    return digest.hexdigest()
