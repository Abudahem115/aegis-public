"""Expected source-set digest after replacing exactly one validated snapshot."""

from hashlib import sha256

from core_engine.exceptions import PatchApplicationDeniedError
from local.cli.frontend_result import FrontendResult


def patched_frontend_source_set_sha256(
    frontend: FrontendResult,
    relative_path: str,
    patched_sha256: str,
) -> str:
    """Return the canonical project digest with one exact digest substitution."""

    digest = sha256()
    replacements = 0
    for owned_path, snapshot in zip(
        frontend.relative_paths,
        frontend.snapshots,
        strict=True,
    ):
        encoded_path = owned_path.encode("utf-8")
        selected_sha = (
            patched_sha256 if owned_path == relative_path else snapshot.sha256
        )
        if owned_path == relative_path:
            replacements += 1
        encoded_sha = selected_sha.encode("ascii")
        digest.update(len(encoded_path).to_bytes(8, "big"))
        digest.update(encoded_path)
        digest.update(len(encoded_sha).to_bytes(8, "big"))
        digest.update(encoded_sha)
    if replacements != 1:
        raise PatchApplicationDeniedError(
            "Patch qualification target is not uniquely owned by the baseline.",
            f"Relative path: {relative_path}; matches: {replacements}.",
        )
    return digest.hexdigest()
