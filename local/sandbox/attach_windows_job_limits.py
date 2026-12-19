"""Attach a blocked worker to a hard-limited Windows Job Object."""

import ctypes
import os

from .windows_job_structures import JobObjectExtendedLimitInformation


def attach_windows_job_limits(
    process_id: int,
    memory_limit_bytes: int,
    cpu_limit_seconds: int,
) -> int | None:
    """Return an owning Job handle on Windows, otherwise return ``None``."""

    if os.name != "nt":
        return None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.SetInformationJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_ulong,
    ]
    kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    job_handle = kernel32.CreateJobObjectW(None, None)
    if not job_handle:
        raise ctypes.WinError(ctypes.get_last_error())
    process_handle = None
    try:
        information = JobObjectExtendedLimitInformation()
        information.BasicLimitInformation.PerProcessUserTimeLimit = (
            cpu_limit_seconds * 10_000_000
        )
        information.BasicLimitInformation.LimitFlags = (
            0x00000002 | 0x00000100 | 0x00002000
        )
        information.ProcessMemoryLimit = memory_limit_bytes
        configured = kernel32.SetInformationJobObject(
            job_handle,
            9,
            ctypes.byref(information),
            ctypes.sizeof(information),
        )
        if not configured:
            raise ctypes.WinError(ctypes.get_last_error())
        process_handle = kernel32.OpenProcess(
            0x0001 | 0x0100 | 0x1000,
            False,
            process_id,
        )
        if not process_handle:
            raise ctypes.WinError(ctypes.get_last_error())
        if not kernel32.AssignProcessToJobObject(job_handle, process_handle):
            raise ctypes.WinError(ctypes.get_last_error())
        return int(job_handle)
    except Exception:
        kernel32.CloseHandle(job_handle)
        raise
    finally:
        if process_handle:
            kernel32.CloseHandle(process_handle)
