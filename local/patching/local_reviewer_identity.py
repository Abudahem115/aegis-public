"""Resolve the audit identity of the OS account running the local CLI."""

import getpass
import os


def local_reviewer_identity() -> str:
    """Return a bounded label for the OS-authorized local process account."""

    username = getpass.getuser().strip() or "unknown"
    if os.name == "nt":
        domain = os.environ.get("USERDOMAIN", "local").strip() or "local"
        return f"windows:{domain}\\{username}"[:4096]
    identity = f"posix:{username}"
    if hasattr(os, "geteuid"):
        identity += f":uid={os.geteuid()}"
    return identity[:4096]
