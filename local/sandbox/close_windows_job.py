"""Release an owning Windows Job Object handle."""

import ctypes
import os


def close_windows_job(job_handle: int | None) -> None:
    """Close a Windows Job handle; closing also kills any surviving worker."""

    if os.name == "nt" and job_handle is not None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle(ctypes.c_void_p(job_handle))
