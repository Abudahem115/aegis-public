"""Hard limits for the local isolated front-end worker.

M18B: these were 120s CPU / 120s wall / 1GB, calibrated for
discovery+validate+parse+link only. M18 wires the same worker to also run
PythonProjectVerifier.analyze() (CFG, data flow, taint, multi-hop,
interprocedural rules/constraints/neutralization/violations/findings, and
two independent Z3 passes per candidate). Z3's own per-call ceiling is
DEFAULT_SOLVER_TIMEOUT_MS = 1_000ms (core_engine/verifiers/contracts/
solver_limits_constants.py); each candidate makes up to 2 such calls per
pipeline it runs through. These raised defaults are a generous, explicitly
provisional ceiling grounded in that per-call bound plus a large margin for
real-project module/candidate counts -- not yet calibrated against a real
end-to-end PythonProjectVerifier run at scale (that measurement belongs to
M18C/M18D, once the wiring exists to produce it). Revisit once real timing
data exists.
"""

from typing import Final

DEFAULT_CPU_LIMIT_SECONDS: Final[int] = 600
DEFAULT_MEMORY_LIMIT_BYTES: Final[int] = 2_147_483_648
DEFAULT_WALL_TIMEOUT_SECONDS: Final[float] = 600.0
MAX_WORKER_REQUEST_BYTES: Final[int] = 65_536
MAX_WORKER_RESPONSE_BYTES: Final[int] = 16_777_216
MAX_WORKER_STDERR_CHARS: Final[int] = 4_096
MAX_EXCLUDED_DIR_ENTRIES: Final[int] = 64
MAX_CHANGED_PATH_ENTRIES: Final[int] = 20_000

SCAN_WORKER_PROTOCOL_VERSION: Final[str] = "aegis.frontend-worker/2.0.0"
# v3 is additive-only and used exclusively when benchmark_evidence=True; the
# v2 wire format below is byte-identical to pre-G2 output otherwise, so the
# frozen container image's v2-only worker keeps rejecting nothing new.
BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION: Final[str] = "aegis.frontend-worker/3.0.0"
# 2.1.0 is additive-only and used exclusively when a non-default rule policy is
# requested, so the v2 wire format stays byte-identical for every ordinary scan
# and the frozen container image's v2-only worker keeps rejecting nothing new.
# A minor bump from v2 rather than a new major: this adds one optional field to
# the v2 shape and does not claim a major version another lane may be using.
RULE_POLICY_WORKER_PROTOCOL_VERSION: Final[str] = "aegis.frontend-worker/2.1.0"
SUPPORTED_WORKER_PROTOCOL_VERSIONS: Final[frozenset[str]] = frozenset(
    {
        SCAN_WORKER_PROTOCOL_VERSION,
        RULE_POLICY_WORKER_PROTOCOL_VERSION,
        BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION,
    }
)

# Versioned memory-measurement contract (G3). The method name is part of the
# record: a consumer must never treat an exact kernel high-water mark and a
# sampled observation as the same quantity, and must never read an absent
# measurement as zero.
MEMORY_MEASUREMENT_SCHEMA_VERSION: Final[str] = "aegis.memory-measurement/1.0.0"
MEMORY_MEASUREMENT_METHOD_CGROUP_V2: Final[str] = "cgroup_v2_memory_peak_exact"
MEMORY_MEASUREMENT_METHOD_UNAVAILABLE: Final[str] = "unavailable"
# 0.4.1: retains reviewed rule policy 4.1.0 and its eleven pinned rules, but
# changes the local scan/repair engine and must not reuse the 0.4.0 image tag.
DEFAULT_SCAN_IMAGE: Final[str] = "aegis-scan-engine:0.4.1"
SCAN_IMAGE_PROTOCOL_LABEL: Final[str] = "io.aegis.scan.protocol"
SCAN_IMAGE_PROTOCOL_MAX_LABEL: Final[str] = "io.aegis.scan.protocol.max"
SCAN_IMAGE_VERSION_LABEL: Final[str] = "io.aegis.version"
DOCKER_SCAN_CPUS: Final[str] = "2.0"
DOCKER_SCAN_PIDS_LIMIT: Final[int] = 128
DOCKER_SCAN_TMPFS_BYTES: Final[int] = 67_108_864
DOCKER_SCAN_INSPECT_TIMEOUT_SECONDS: Final[float] = 30.0
DOCKER_SCAN_CONTROL_TIMEOUT_SECONDS: Final[float] = 30.0
DOCKER_SCAN_PROJECT_ROOT: Final[str] = "/workspace"
DOCKER_SCAN_SOURCE_ROOT: Final[str] = "/opt/aegis"
DOCKER_PARSE_CACHE_ROOT: Final[str] = "/aegis-tmp/cache"
DOCKER_SCAN_WORKER_CODE: Final[str] = (
    "import sys;"
    "sys.path.insert(0,'/opt/aegis');"
    "from local.sandbox.run_frontend_worker import run_frontend_worker;"
    "raise SystemExit(run_frontend_worker())"
)
