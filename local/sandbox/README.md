# AEGis Local Worker Isolation

`local/sandbox` is the versioned controller/worker boundary for local AEGis
analysis. It contains native parser and solver failures, applies outer resource
ceilings, and exchanges bounded JSON. Both Process and Container modes invoke
the same language-general `run_project_frontend()` composition; no verifier or
language semantics live here.

## Execution model

```text
                           worker-v2 request
trusted CLI controller -------------------------------+
       |                                               |
       | Process                                       | Container
       v                                               v
Windows Job Object / POSIX RLIMIT             local Docker socket only
       |                                      inspected signed image ID
       v                                               |
isolated Python worker                                 v
                                             no-network container
                                             read-only root + project
                                             non-root + cgroup/RLIMIT
                                             private tmpfs parse cache
                                                      |
                discovery -> validation -> parsers -> linking -> verification
                                                      |
                          worker-v2 response <---------+
```

The exact protocol is `aegis.frontend-worker/2.0.0`. V2 requires explicit
exclusions, changed-file scope, and a controller-selected cache root. The worker
rejects unknown request keys instead of silently ignoring a newer controller.
Process workers receive the controller's per-user cache path; Container workers
receive `/aegis-tmp/cache`, never a host-home mount.

## Hard boundaries

| Boundary | Default | Enforcement |
| --- | ---: | --- |
| Wall time | 600 seconds | trusted controller timeout |
| Memory | 2 GiB | Job Object/RLIMIT or Docker cgroup + RLIMIT |
| CPU time | 600 seconds | Job Object or POSIX `RLIMIT_CPU` |
| Container CPUs | 2 | Docker cgroup |
| Container PIDs | 128 | Docker pids controller |
| Request | 64 KiB | controller and worker byte checks |
| Response | 16 MiB | controller and worker byte checks |
| Forwarded failure detail | 4 KiB | bounded controller projection |

`aegis.toml` may only reduce the three worker resource limits. It cannot select
an image, weaken isolation, exclude project directories, or disable rules.

## Container policy

- The Docker endpoint must be local `npipe://` or `unix://`; inherited remote,
  TLS, context, and certificate overrides are removed.
- The tag is inspected once; execution uses the resulting `sha256:` image ID.
- Image OS, product label, and worker protocol must match the controller.
- The CLI verifies a qualified Cosign v3 standardized bundle over that image ID
  before container creation. Missing/partial/failing signature input is fatal.
- `--pull never`, `--network none`, `--ipc none`, read-only root/project,
  recursive read-only bind propagation, no capabilities, no privilege
  escalation, non-root UID/GID, bounded PIDs/files/core/swap, and a 64 MiB
  no-exec tmpfs are applied.
- No Docker socket, host home, credential directory, or writable project is
  mounted. There is never a silent fallback to Process.

Process remains the compatibility default by the previously recorded product
decision. This is explicit policy, not an accidental fallback: Container mode
requires an installed signed release bundle, while Process works immediately
for local development. All three analysis commands support both modes.

## Failure and provenance

Typed validation/parser/linker failures cross the protocol without becoming
success. Infrastructure, protocol, image, timeout, OOM, signature, and worker
contract failures use the stable sandbox error category. Every created
container is force-removed on handled success/failure. Reports identify the
isolation backend, limits, immutable image ID, protocol, filesystem/network
policy, and signature-verification state.

## Verification entry points

- `scripts/test_layer5.ps1`: Layer 5 unit/contract gate;
- `scripts/test_layer5.ps1 -LiveDocker`: adds live Process/Container parity and
  Docker patch-functional tests;
- `tests/unit/test_docker_scan_sandbox.py`: lifecycle/adversarial contracts;
- `tests/integration/test_docker_scan_sandbox.py`: opt-in live semantic parity;
- `docker/scan/README.md`: build, sign, distribute, and install workflow.
