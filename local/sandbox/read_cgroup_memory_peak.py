"""Read the kernel's exact memory high-water mark for this cgroup.

cgroup v2 maintains `memory.peak` as a high-water mark over the whole cgroup,
so a single read after the work is done yields the true peak with no sampling
and no measurement overhead. This exists because the obvious alternative does
not work: `docker stats` needs roughly 1.3-2.0 seconds per call while a real
scan container lives for about 1.5 seconds, so polling a scan captures zero
samples rather than an imprecise value.

Returns None rather than raising or guessing whenever the file is absent or
unreadable -- cgroup v1 hosts, non-Linux process isolation, or a restricted
mount. A caller must report an absent measurement as absent; it must never be
reported as zero, and a `None` here must never be presented as a measured peak.
"""

from pathlib import Path

CGROUP_V2_MEMORY_PEAK_PATH = "/sys/fs/cgroup/memory.peak"


def read_cgroup_memory_peak() -> int | None:
    """Return the cgroup's exact peak memory in bytes, or None if unavailable."""

    try:
        raw = Path(CGROUP_V2_MEMORY_PEAK_PATH).read_text(encoding="ascii")
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    try:
        peak = int(raw.strip())
    except ValueError:
        return None
    return peak if peak >= 0 else None
