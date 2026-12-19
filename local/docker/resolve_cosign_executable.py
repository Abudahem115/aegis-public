"""Resolve the qualified Cosign command across supported host installers."""

import shutil


def resolve_cosign_executable() -> str:
    """Prefer the standard command, then Winget's official Windows alias."""

    return (
        shutil.which("cosign")
        or shutil.which("cosign-windows-amd64")
        or "cosign"
    )
