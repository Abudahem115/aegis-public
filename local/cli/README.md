# AEGis Local CLI

`local/cli` is the local presentation and controller boundary for AEGis. It turns
the public `core_engine` contracts into terminal commands, deterministic
non-interactive text or JSON reports, and stable process exit codes. It does
not implement validation, parsing, linking, verifier semantics, remediation,
Git, cache, or worker-limit rules. It owns the explicit product rule selection
and presentation policy while depending only on public `core_engine` APIs.

`scan` and patch preview are deliberately read-only. The separate `patch
--apply INDEX` path may modify exactly one file only after a full temporary-copy
replay reaches `VERIFIED`, the reviewer types a proposal-bound approval phrase,
and the source is proven unchanged. A verifier-backed verdict remains bounded
to its versioned rules and declared completeness; it is not a claim that the
project is universally safe.

The no-command landing page uses the permanent shield-and-vigil AEGis identity,
tagged `STRUCTURE FIRST. TRUST EARNED.` The shield uses Cyan, the product name
uses bright White, and the centered product line uses bold Gold/Yellow for
strong contrast on dark terminals. Green/Yellow/Red remain semantic states.
The artwork remains ASCII-only so its geometry survives Windows and Linux
terminal fonts. Running bare `aegis` displays only the identity, product
description, and global options. `aegis --help` owns the complete command
reference. Command reports and errors do not repeat the large identity.

## Identity semantics

The logo is a compact statement of the product model, not decoration:

- the shield represents the boundaries of protection and validation;
- the eye represents complete visibility into project structure;
- the central `O` represents deterministic analysis around one stable axis;
- `STRUCTURE FIRST. TRUST EARNED.` is the permanent product statement: trust is
  a result of inspected structure, never an unsupported claim.

Color defaults to `auto`: it is enabled only for a compatible interactive TTY.
Windows virtual-terminal processing is enabled through the standard library
when available. Redirected output and JSON remain clean. The policy can be
controlled explicitly before the subcommand:

```powershell
aegis --color always doctor
aegis --color never scan .
$env:NO_COLOR = "1"
aegis scan .
```

`NO_COLOR` is honored in automatic mode. `--color always` is intended for demos
or terminals whose capability cannot be detected; it may emit ANSI sequences
when redirected. JSON and all command reports remain banner-free; JSON also
remains color-free.

An interactive text `scan` displays a live ASCII activity frame with both the
current phase duration and total elapsed time on `stderr`. The live line is
cleared before the report. A final `EXECUTION TIME` section appears after all
structural and trust results, lists the measured discovery, validation, parser,
linking, and verification durations, and leaves `TOTAL` as the final output line. Timing is
suppressed for JSON and non-interactive/captured execution, and a terminal
drawing failure cannot fail or change the underlying scan.

## Current flow

```text
Developer terminal
       |
       v
local/cli
  - parse arguments
  - select an explicit registered language
  - classify failures into exit codes
  - render text or versioned JSON
       |
       v
core_engine/validation
  discover -> enforce project boundary -> immutable FileSnapshot
       |
       v
core_engine/parsers
  registry -> Python plugin -> normalized IR -> project linking
       |
       v
core_engine/verifiers
  CFG/data flow/taint -> reviewed rules -> solver evidence
  -> family coverage accounting -> ProjectVerificationResult
       |
       v
FrontendResult + CLI-layer SecurityVerdict
       |
       +--> human-readable terminal report
       `--> aegis.cli.frontend-report.v5 JSON

Finding -> core_engine/patchers -> temporary full security replay
        -> Docker baseline/patched tests -> local HITL -> atomic replacement
        -> final security scan + Docker test -> receipt or safe rollback
```

Python is the first registered language. Discovery suffixes come from the
selected plugin's capabilities; command handlers do not hard-code `.py` or
branch into Python parsing logic. Additional languages can be composed in
`create_default_language_registry.py` when their plugins are ready.

## Commands

The top-level `aegis --help` exposes only the end-user contract: `init`,
`scan`, `patch`, and `doctor`. A developer who
uses AEGis to analyze a project is still a product user, so the public command
surface is not divided by profession. It contains `init`, `scan`, `patch`, `doctor`,
project and language selection, output controls, and standard miscellaneous
options.

The top-level reference follows a stable, category-based layout inspired by
mature command-line tools: user commands, project specification, output, and
miscellaneous options. It does not duplicate usage examples; command-specific
syntax remains available through `aegis COMMAND --help`, while worked examples
live in this README.

Internal inspection commands used to develop, verify, and audit the front end
are deliberately hidden from the public help and documented separately in
[`DEVELOPER_COMMANDS.md`](DEVELOPER_COMMANDS.md). They are not part of the
end-user CLI contract.

Run every currently implemented front-end stage:

```powershell
aegis scan C:\path\to\project
aegis scan . --language python --format json
aegis init C:\path\to\project
aegis scan . --isolation container --signing-key C:\release\cosign.pub --signature-bundle C:\release\engine-image.sigstore.json
```

`--isolation process` is the explicit compatibility default.
`--isolation container` requires the preloaded, version-labeled
`aegis-scan-engine:0.4.1` image (or an explicit `--engine-image`) plus a verified
Cosign bundle. It runs the complete validation-through-verification pipeline in
a no-network read-only container, never pulls, and never falls back to Process.

`--exclude DIR` (repeatable) adds one caller-supplied directory basename to
discovery's exclusions, under both `--isolation` modes. It only ever adds to
the built-in exclusion set (`.git`, `node_modules`, `.venv`, and similar); it
can never narrow discovery back down to a repository-hidden default path.
There is no equivalent project-file setting: `aegis.toml` cannot declare scan
exclusions, so a project cannot hide its own files from analysis.

`--changed-only` analyzes only files with uncommitted Git working-tree
changes (modified, staged, or untracked; deleted files are dropped since
there is nothing left to scan), under both `--isolation` modes. Capture runs
in the trusted controller, never inside the isolated worker or container
(the Docker scan image has no `git` binary), and fails closed with
`GitCaptureError` (exit code `11`) when the project is not a usable Git
working tree -- it never silently falls back to a full scan.

`--signing-key PATH --signature-bundle PATH` is mandatory for the public
Container path. The controller first resolves and validates the image, then
uses qualified Cosign `>=3.1.3,<4.0.0` to verify a standardized Sigstore bundle
over the exact image ID, before container creation. Missing, partial, ignored,
or failed signature input is `ImageSignatureError` (exit code `8`). The offline
build/install workflow and trust trade-offs are documented in
`docker/scan/README.md`. A hidden explicit unsigned switch exists only for
local qualification and is documented in `DEVELOPER_COMMANDS.md`.

Every report carries `execution_environment.memory_measurement`, schema
`aegis.memory-measurement/1.0.0`. Under `--isolation container` it reports the
exact cgroup v2 high-water mark (`method: cgroup_v2_memory_peak_exact`,
`sampled: false`), read inside the container because the cgroup is destroyed
the moment it exits. Under `--isolation process` there is no cgroup, so
`peak_memory_bytes` is `null` with `method: unavailable` -- an absent
measurement, never a measured zero.

Two cautions on that number. It counts reclaimable page cache as well as
anonymous memory, so it is not a working-set figure; and it is therefore
sensitive to cache warmth -- the first run after an image is built measured
about 2.2x a warm run. Compare warm runs with warm runs.

Every `scan` transparently caches parse results (only parsing -- linking and
verification always run in full). Process uses `~/.aegis/cache/parse`, outside
the project; Container uses private `/aegis-tmp/cache`, never a host mount.
A cloned repository therefore cannot plant an entry for a later run to trust.
Entries are content-addressed by the
file's own SHA-256 plus the exact running parser/grammar identity: an
unchanged file across separate scans is a cache hit; a changed file, or any
parser/grammar upgrade, is a clean miss. Every cache hit is independently
re-validated against the engine's own structural contract
(`parsed_module_contract_error`) before it is trusted, so a corrupted or
tampered cache entry degrades to a plain re-parse, never a wrong result. The
`parsers` stage's `metrics.parse_cache.{hits,misses}` in every report make
this visible rather than a silent side effect.

Preview deterministic remediation proposals without changing the project, or
interactively qualify and apply one proposal that passed full-project security
replay:

```powershell
aegis patch C:\path\to\project
aegis patch . --format json
aegis patch . --apply 1 --test-image python:3.12-slim
```

`--apply` is unavailable to redirected or JSON invocations. Before showing the
approval phrase it requires baseline and patched `unittest` runs to pass inside
the same content-addressed, no-network, read-only Docker image. No discovered
tests, unavailable Docker, missing dependencies, timeout, OOM, or test failure
blocks the write. It then requires the exact phrase
`APPLY patch-proposal:<sha256>`.

Walk one project through every analysis layer and on into repair and approval
with a single command:

```powershell
aegis scan C:\path\to\project --fix
```

`--fix` prints the analysis as five layers -- structural front end, flow
analysis, rules and path feasibility, neutralization and proof, family coverage
and verdict -- and then runs the `patch --apply` gates on the first
security-verified proposal: full-project re-verification of a patched copy,
baseline and patched Docker `unittest` runs, the exact approval phrase, and the
atomic write with its final rescan, retest and rollback. It stops at the first
step that does not pass, names that step, and exits `1` without modifying the
project. Control-flow graphs, reaching definitions and taint flows are not kept
as results of their own, so those lines show where each finding keeps them --
its definition chain and witness path -- rather than a count.

It adds no gate and relaxes none. It analyzes in-process with the built-in
exclusions, as `patch` does, so it refuses `--format json`, `--isolation
container`, `--engine-image`, the signature options, `--exclude`, and
`--changed-only` rather than ignoring them (exit code `7`). A redirected
invocation stops after security re-verification, before any Docker test runs.
`aegis patch PROJECT --apply N` selects a proposal other than the first
verified one. Without `--fix`, `scan` never writes.

An installed `aegis.exe` runs whichever checkout its virtual environment was
installed from. In a checkout that shares another checkout's environment -- a
`.aegis\worktrees` checkout, for instance -- `aegis.cmd` at the repository root
runs this checkout's code from any directory (`aegis` in `cmd` from the
repository root, `.\aegis.cmd` in PowerShell).

Exercise the actual installed Python parser, pinned Tree-sitter manifest,
grammar ABI, IR schema, and registry wiring:

```powershell
aegis doctor
aegis doctor --format json
aegis doctor --isolation container
```

`--isolation container` verifies the pinned image's own bundled parser stack
instead of the host's, using the same never-pulls/never-falls-back contract
as `scan`. It mounts a fresh, dedicated, empty placeholder directory (never
a real project, never the shared host temp root) purely because Docker
requires some directory to bind; the worker's doctor check never reads it.

Other standard entry points are:

```powershell
aegis --help
aegis --version
aegis
python -m local.cli scan .
```

## Stage meanings

| Stage | What success proves | What it does not prove |
| --- | --- | --- |
| `discovery` | The source set was deterministically enumerated within validation budgets. | Files are syntactically or semantically safe. |
| `validation` | Every selected file became an immutable, hash-bound snapshot. | The language grammar accepts the source. |
| `parsers` | The selected plugin produced contract-validated normalized IR. | Calls resolve or vulnerabilities are absent. |
| `linking` | Every modeled call has one resolved or reasoned-unresolved edge. | Unresolved calls are safe or security verification has run. |
| `verification` | The configured, versioned verifier rules ran and all evidence, Findings, and family gaps were preserved. | A partial run is clean, every runtime behavior was modeled, or the project is universally safe. |

`scan` reports one of four CLI-layer statuses:

```text
FINDINGS DETECTED / NO FINDINGS DETECTED / INCONCLUSIVE / NOT AVAILABLE
```

`NO FINDINGS DETECTED` is possible only for a complete configured run. Any
family-accounting gap or other partial analysis yields `INCONCLUSIVE`. The CLI
never translates parser success into `SAFE`, `SECURE`, project-wide `UNSAT`,
or an equivalent unsupported claim.

## Output contract

Text output is for people. JSON output is for scripts and later CI/server
adapters. JSON uses the versioned schema
`aegis.cli.frontend-report.v5` for `scan` and contains:

- project root and explicit language identity;
- last completed stage;
- ordered stage metrics;
- parser, grammar, ABI, and IR provenance when parsing ran;
- the Process or Docker isolation mode, enforced resource backend, and exact
  scan image ID when Container mode is selected;
- immutable `aegis.toml` provenance, effective resource limits, full versus
  changed-worktree scope, and signature-verification state;
- bounded file, module, and call-edge details for `inspect`;
- architectural warnings;
- the derived security verdict, project-verification identity, and bounded
  CWE-family coverage counts.

Reports never include source-code contents. No timestamp or elapsed duration is
placed in the JSON schema, so the same unchanged project produces the same JSON
apart from an intentionally supplied project path. Interactive text timing is
presentation-only and is never serialized into that schema.

Version `v5` adds controller-cross-checked project configuration and scan-scope
provenance over v4's M21 family coverage. `inspect` remains capped below
verification and uses `v2`; `v3` remains separately callable for compatibility
and regression tests. Schema evolution is explicit rather than silently
extending an older contract.

`patch` preview uses the separate deterministic schema
`aegis.patch-report/2.0.0`. It contains IDs, rule/strategy provenance, target
path and line, replacement, rationale, attempt outcomes, completeness, and
before/after hashes; it never contains the original source file. Preview labels
proposals `security_verified` and functional qualification `not_run`, avoiding
the false implication that security replay alone is apply readiness.

## Exit codes

| Code | Name | Meaning |
| ---: | --- | --- |
| `0` | `SUCCESS` | The requested operation completed and no Finding or partial verification requires a distinct status. |
| `1` | `FINDINGS_PRESENT` | At least one bounded verifier Finding was produced. |
| `2` | `USAGE_ERROR` | `argparse` rejected command syntax or an option. |
| `3` | `VALIDATION_ERROR` | Discovery or immutable snapshot validation failed. |
| `4` | `PARSER_ERROR` | Registry, grammar, ABI, syntax, encoding, or parser execution failed. |
| `5` | `LINKER_ERROR` | Project-module or call-graph linking failed. |
| `6` | `VERIFICATION_INCONCLUSIVE` | No Finding was produced, but verification completeness is partial. |
| `7` | `PATCH_ERROR` | Proposal, security replay, Docker functional qualification, approval, drift, final scan/test, rollback, or restricted-write validation failed. |
| `8` | `SANDBOX_ERROR` | Local Docker routing, image identity, container lifecycle, protocol, timeout, OOM, or isolated execution failed. |
| `9` | `CONFIGURATION_ERROR` | `aegis.toml` violated its schema, root keys, table shape, or permitted resource-limit range. |
| `10` | `INTERNAL_ERROR` | An unexpected implementation failure reached the process boundary. |
| `11` | `GIT_CAPTURE_ERROR` | `--changed-only` requested Git working-tree status on a project that is not a usable Git repository, or Git itself failed. |

Typed engine exceptions are classified at `main.py`; command handlers do not
silently continue after a failed stage. Text and JSON failures go to `stderr`,
while successful reports go to `stdout`.

## Security and ownership boundaries

- The CLI only reads the requested project through `core_engine/validation`.
- It does not execute analyzed source code.
- `scan`, `inspect`, and `doctor` execute through an explicit signed Docker
  container or the bounded compatibility Process worker.
- Process mode uses Windows Job Objects or POSIX limits. Container mode adds a
  local-socket-only Docker boundary, read-only root/project mounts, no network,
  no capabilities, non-root identity, and cgroup limits.
- Human-readable output escapes terminal control, format, bidi, newline, and
  surrogate characters originating in paths or engine diagnostics.
- It does not bypass engine size, entry-count, symlink, or parser-complexity
  limits.
- It does not catch and downgrade typed engine failures inside a stage.
- Git change capture runs only in the trusted controller. Parse-cache writes
  are best-effort and live outside the project in Process mode or inside private
  tmpfs in Container mode. Neither can change analysis semantics.
- Process scans perform no engine network operation; Container scans and patch
  tests use only a verified local Docker socket and disable container networking.
- `scan`, `doctor`, `inspect`, and patch preview never modify source files.
- `patch --apply INDEX` delegates to `local/patching`, the single mutable
  boundary. It requires a complete security outcome, passing baseline/patched
  Docker tests on one image ID, an interactive exact approval, root-contained
  non-symlink path, unchanged validated source set, exact reverified bytes,
  immediate pre-write test, same-directory atomic replacement, final full
  scan/test, and safe rollback on final failure.
- `local/sandbox` owns Process and Docker execution; `local/docker` owns shared
  local-daemon/signature routing; `local/config`, `local/git`, and `local/cache`
  own their separate controller/storage contracts.
- Patch application is never a side effect of `scan` or `inspect`.

## Source layout

The project rule of one module-level production function per file applies to
this directory and is enforced by `tests/unit/test_one_function_per_file.py`.
Dataclasses, enums, and constants have dedicated modules. `__init__.py` only
exports the stable `main` entry point.

The main responsibility groups are:

- argument contract: `build_argument_parser.py`, `parse_detail_limit.py`;
- command handlers: `run_scan_command.py`, `run_patch_command.py`,
  `run_inspect_command.py`, `run_doctor_command.py`;
- engine composition: `create_default_language_registry.py`,
  `run_project_frontend.py`;
- immutable result and stage identity: `frontend_result.py`,
  `pipeline_stage.py`;
- presentation: `frontend_result_to_dict.py`, `frontend_result_to_dict_v4.py`,
  `render_text_report.py`,
  `render_doctor_report.py`, `render_cli_error.py`, `render_cli_banner.py`;
- untrusted terminal-text policy: `sanitize_terminal_text.py`,
  `sanitize_terminal_value.py`;
- terminal policy: `terminal_supports_color.py`, `terminal_style.py`;
- process contract: `main.py`, `exit_code.py`, `__main__.py`.

## Implemented Layer 5 scope and deferred product work

The completed executable and live signed-Container qualification audit is
recorded in
`docs/evidence/layer-5-final-audit-2026-08-29.md`.

Layer 5 now contains a strict project configuration, byte-exact Git change
capture with explicit partial-scan semantics, content/parser-identity parse
cache, worker protocol v2, signed offline image release/install scripts, and
matching Process/Container command boundaries. A production release operation
must still supply its own protected signing key; the repository intentionally
does not contain private key material.

`aegis init` and a project configuration schema closed in M24
(`docs/evidence/project-configuration-milestone-24-2026-08-28.md`). The
parse-result cache closed in M26 (below) -- deliberately scoped to parsing
only, not full-project incremental *verification* caching, which the M26
record explains cannot be done per-file without reopening interprocedural
soundness. Git change capture closed with `aegis scan --changed-only`,
above. `scan`, `inspect`, and `doctor` all support `--isolation container`
identically as of 2026-08-29
(`docs/evidence/inspect-container-isolation-2026-08-28.md`,
`docs/evidence/doctor-container-isolation-2026-08-28.md`); making `container`
the *default* isolation mode remains the deliberate, user-confirmed
compatibility policy. It is no longer an unimplemented security fallback:
Container is fail-closed and signature-required, while the default avoids
making a separately installed release artifact mandatory for first use.

Server, webhook, database, registry publication, and CI/CD integration remain
future product surfaces. They must not be simulated in the local CLI.

## Verification

From the repository root with Python 3.12 and pinned dependencies installed:

```powershell
python -m unittest discover -s tests -t . -v
python -m local.cli doctor
python -m local.cli scan .
python -m local.cli patch .
```

The test suite covers the process entry point, deterministic versioned JSON,
stage stopping, real multi-file linking and verification, family-accounting
projection, Finding/inconclusive exit codes, ABI diagnostics, and the
prohibition against claiming that parser success or partial verification is
safe. `test_patcher_layer_closure.py` additionally covers CWE-78/CWE-94 local
and interprocedural containment, temporary replay, Docker policy, functional
regression rejection, exact approval, atomic write, stale-source denial, final
rescan/retest, and rollback. The opt-in live Docker suite is
`tests/integration/test_docker_functional_patch_gate.py`. M23 additionally
covers full-scan Docker policy, remote-endpoint rejection, protocol forgery,
timeout/OOM, no-fallback behavior, and live Process/Container semantic parity
in `tests/unit/test_docker_scan_sandbox.py` and
`tests/integration/test_docker_scan_sandbox.py`.
