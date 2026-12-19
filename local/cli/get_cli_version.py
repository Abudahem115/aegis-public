"""Resolve the installed AEGis distribution version."""

from importlib.metadata import PackageNotFoundError, version


def get_cli_version() -> str:
    """Return package metadata while supporting direct source-tree execution."""

    try:
        return version("aegis-core-engine")
    except PackageNotFoundError:
        return "0.4.1"
