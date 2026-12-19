"""Apply worker CPU and address-space limits on POSIX hosts."""

import os


def apply_posix_resource_limits(
    memory_limit_bytes: int,
    cpu_limit_seconds: int,
) -> None:
    """Install hard limits where the standard POSIX resource API exists."""

    if os.name != "posix":
        return
    import resource

    resource.setrlimit(
        resource.RLIMIT_AS,
        (memory_limit_bytes, memory_limit_bytes),
    )
    resource.setrlimit(
        resource.RLIMIT_CPU,
        (cpu_limit_seconds, cpu_limit_seconds),
    )
