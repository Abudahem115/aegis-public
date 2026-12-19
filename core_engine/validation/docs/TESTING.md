# Validation Testing and Closure

This document defines verification commands, coverage, architectural gates,
release conditions, and Definition of Done for `core_engine.validation`.

See the package [README](../README.md) for workflow, [CONTRACT.md](./CONTRACT.md)
for behavior, and [SECURITY.md](./SECURITY.md) for the threat boundary.

## Standard verification commands

Run from the repository root.

### Unit and architecture tests

```powershell
python -m unittest discover -s tests -t . -v
```

The suite uses the Python standard library and requires no third-party test
framework.

### Bytecode compilation

```powershell
python -m compileall -q core_engine tests
```

### Source API smoke test

```powershell
python -c "from core_engine.validation import FileSnapshot, assert_file_bounds, discover_project_files, read_file_snapshot, validate_file; print('ok')"
```

### Package build

```powershell
python -m pip wheel --no-deps --no-build-isolation --no-cache-dir --wheel-dir dist .
```

The built Wheel must also pass the public-API smoke import from a directory that
cannot import the workspace source tree accidentally.

## Test inventory

[`tests/unit/test_validation.py`](../../../tests/unit/test_validation.py) covers:

| Area | Covered behavior |
|---|---|
| Path resolution | Relative candidates resolve against the declared root. |
| Containment | Cross-root traversal is rejected. |
| Missing targets | Preflight defers existence; authoritative validation fails closed. |
| File type | A directory is rejected as non-regular. |
| Hard size | Exact boundary accepted; overflow rejected; invalid policy rejected. |
| Snapshot | Canonical path, raw bytes, byte count, line count, and SHA-256 verified. |
| Authoritative read | Relative path supported and actual bytes bounded. |
| Warning policy | Threshold emits `ArchitecturalQualityWarning`; zero disables it. |
| Discovery order | Deterministic and case-insensitive. |
| Coverage visibility | Dotfiles, CI workflows, docs, and legacy paths remain visible. |
| Default exclusions | Dependency directory output is excluded. |
| Policy validation | Invalid extension and directory-exclusion inputs rejected. |
| Target validation | Missing discovery root rejected. |
| Traversal failure | `scandir` failure rejects the complete operation. |
| Escaping file link | Rejected when symbolic links are available. |
| Internal directory link | Rejected rather than silently skipped when links are available. |

[`tests/unit/test_validation_security.py`](../../../tests/unit/test_validation_security.py)
covers aggregate budgets, incremental entry consumption, stable nonzero file
identity, change-time and verification-reread mutation detection, typed read
errors, file-link canonicalization/deduplication, FIFO rejection, traversal
replacement, and snapshot immutability.

[`tests/integration/test_validation_parser_pipeline.py`](../../../tests/integration/test_validation_parser_pipeline.py)
proves the real discovery, descriptor snapshot, project parsing, and multi-file
CallGraph path. It changes a file after capture and verifies that parsing remains
bound to the captured SHA-256 bytes rather than reopening the path.

[`tests/unit/test_one_function_per_file.py`](../../../tests/unit/test_one_function_per_file.py)
enforces:

- no more than one module-level production function per `core_engine` file;
- no nested functions outside class definitions;
- no lambdas outside class definitions;
- class methods remain with their owning class.

## Latest verification snapshot

Closure verification completed on 2026-08-06:

| Check | Result |
|---|---|
| Tests discovered | 92 |
| Linux Docker | 92 passed, 0 skipped |
| Native Windows | 88 passed, 4 platform-unavailable link/FIFO skips |
| Tests failed | 0 |
| Source public-API import | Passed |
| Bytecode compilation | Passed |
| Wheel build | Passed |
| Wheel public-API import | Passed |
| Strict Pyright | 0 errors, 0 warnings |
| Focused Ruff (`E9,F,B,S`) | Passed |
| Bandit | Passed |
| `pip check` | Passed |
| Dependency vulnerability audit | No known vulnerabilities found |

The four Windows skips cover file/directory symlinks and FIFO behavior that the
host cannot create. They are not counted as passes. The complete Linux Docker
run executed and passed all four cases.

## Release test matrix

Before production release, run the suite in at least one environment that can
create file and directory symbolic links.

| Environment | Required outcome |
|---|---|
| Current supported Python on Linux | All tests execute; no symlink skips. |
| Supported Windows without link privilege | Non-link tests pass; skips explicitly reported. |
| Windows Developer Mode or elevated link-capable host | All tests execute; no symlink skips. |
| Wheel isolation smoke test | Public API imports from Wheel without workspace path. |

If only one link-capable release environment is available, Linux is sufficient
for the release gate while Windows-specific junction behavior should remain in a
dedicated platform test backlog.

## Definition of Done

The preliminary-filtering module is development-complete when all checked items
remain true:

- [x] package-root API is explicit and importable;
- [x] discovery is deterministic and fails closed;
- [x] path containment is rooted and cross-drive safe;
- [x] non-regular filesystem objects are rejected;
- [x] file/entry/aggregate discovery budgets and per-file byte limits apply;
- [x] parser bytes come from the descriptor-backed validation operation;
- [x] pathname replacement, metadata change, and same-metadata content mutation
      are rejected through identity checks and a verification reread;
- [x] immutable output includes canonical path, content, size, line count, and
      SHA-256;
- [x] architectural threshold is configurable and warning-only;
- [x] operational failures use typed exceptions;
- [x] one-function-per-file architecture is test-enforced;
- [x] defaults and override semantics are documented;
- [x] downstream obligations and non-guarantees are documented;
- [x] all Linux closure tests pass without skips;
- [x] source import, compile check, Wheel build, and isolated Wheel import pass;
- [x] file/directory symlink and FIFO tests execute successfully on Linux.

Windows junction behavior remains a platform-specific regression item, not an
unreported guarantee.

## Regression gates

Every change to this package must satisfy:

1. existing tests remain green;
2. changed behavior receives a focused test;
3. architecture test remains green;
4. source and Wheel imports remain green;
5. documentation links resolve;
6. `README.md`, `CONTRACT.md`, `SECURITY.md`, and this file remain consistent;
7. security guarantee changes update the project assurance baseline;
8. no build artifacts or temporary directories remain in the workspace.

Changes to default exclusions, size limits, link behavior, containment,
descriptor identity, or failure policy require security review.

## Recommended future tests

These additions would improve defense-in-depth coverage without changing the
current behavioral contract:

- Windows junction behavior on a supported host;
- invalid UTF-8 line-count behavior while preserving raw bytes;
- network-filesystem behavior if such filesystems become supported.

Future-test recommendations are not current feature promises.

## Closure decision

The module is closed for development of its defined preliminary-filtering scope.
The next layer may proceed using the handoff contract in
[CONTRACT.md](./CONTRACT.md#contract-for-the-next-layer).

Production deployment remains conditional on the read-only sandbox/process
controls and residual-risk rules in the project-wide
[security assurance baseline](../../../docs/security_assurance_baseline.md).
