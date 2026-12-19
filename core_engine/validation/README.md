# Validation Layer: Preliminary Filtering Boundary

`core_engine/validation` is AEGis's first trust boundary. It discovers candidate
source files inside a declared project root, rejects unsafe filesystem objects,
enforces hard resource limits, and returns immutable byte snapshots to the
explicit parser stage.

It answers one question:

> Can AEGis safely and deterministically accept these exact file bytes as parser
> input without escaping the project root or consuming an unbounded file?

A successful result is **not** a vulnerability verdict, syntax validation, or a
formal proof of source-code safety.

## Status

- **Scope:** preliminary filesystem and byte filtering.
- **Lifecycle:** development-complete for the documented scope.
- **Failure policy:** fail closed on security or operational uncertainty.
- **Stable import surface:** `core_engine.validation`.
- **Downstream rule:** parse `FileSnapshot.content`; never reopen
  `FileSnapshot.path` for validated input.
- **Verified platforms:** Windows native tests plus a complete Linux Docker run
  that executes the symlink and FIFO cases.

## Documentation map

| Document | Use it for |
|---|---|
| This README | Purpose, workflow, quick usage, API summary, and handoff. |
| [`docs/CONTRACT.md`](./docs/CONTRACT.md) | Exact API contracts, policies, edge cases, and module responsibilities. |
| [`docs/SECURITY.md`](./docs/SECURITY.md) | Security invariants, exception behavior, platform details, and limits. |
| [`docs/TESTING.md`](./docs/TESTING.md) | Verification commands, coverage, Definition of Done, and change gates. |

## Responsibilities

This package:

1. validates discovery and resource-policy inputs;
2. streams project entries with `scandir` and stops at the configured entry
   budget before preloading an unbounded directory;
3. applies deterministic directory and filename-suffix policies;
4. resolves candidate paths against a declared security root;
5. rejects traversal, escaping links, unsafe directory links, and non-regular
   files;
6. enforces file-count, entry-count, aggregate-byte, and per-file byte ceilings;
7. detects pathname, identity, metadata, and same-metadata content changes
   around two bounded reads of the same descriptor;
8. returns immutable raw bytes, canonical path metadata, a line count, and a
   SHA-256 digest;
9. emits a non-fatal warning for unusually large source files.

This package does **not** perform language detection, encoding validation,
syntax parsing, AST/CFG construction, taint analysis, CWE detection, SMT
solving, remediation, source execution, archive inspection, or sandbox
enforcement. See [the complete scope boundary](./docs/CONTRACT.md#scope-boundary).

## Architecture rules

- One module-level production function per Python file, including private
  helpers.
- No nested production functions or lambdas outside class definitions.
- Class methods stay with their owning class.
- `__init__.py` contains exports only.
- Files beginning with `_` are package-private implementation details.
- Operational failures propagate as typed exceptions.
- Validated content is captured once and passed forward as immutable bytes.

The architecture test in
[`tests/unit/test_one_function_per_file.py`](../../tests/unit/test_one_function_per_file.py)
enforces the function-file boundary.

## Workflow

```text
                     PROJECT ROOT
                          |
                          v
            +--------------------------------+
            | discover_project_files()       |
            |--------------------------------|
            | Validate discovery options     |
            | Stream entries fail-closed    |
            | Reject unsafe links and types  |
            | Apply file-suffix policies     |
            | Enforce aggregate budgets     |
            | Sort paths deterministically  |
            +---------------+----------------+
                            |
                            | list[str]
                            v
                   FOR EACH SOURCE FILE
                            |
                            v
            +--------------------------------+
            | validate_file()                |
            | Orchestrates the steps below   |
            +---------------+----------------+
                            |
                            v
            +--------------------------------+
            | assert_file_bounds()           |
            |--------------------------------|
            | Resolve path against root      |
            | Prove path containment         |
            | Preflight regular type + size  |
            +---------------+----------------+
                            |
                            | resolved path
                            v
            +--------------------------------+
            | read_file_snapshot()           |
            |--------------------------------|
            | Open one secure descriptor     |
            | Verify regular type and size   |
            | Recheck identity before read   |
            | Read within hard byte boundary |
            | Verify by bounded descriptor   |
            | reread + final identity check  |
            | Calculate SHA-256 + line count |
            +---------------+----------------+
                            |
                            | FileSnapshot
                            v
            +--------------------------------+
            | Architectural line warning     |
            | Warning only, never a verdict  |
            +---------------+----------------+
                            |
                            v
            +--------------------------------+
            | Immutable FileSnapshot         |
            |--------------------------------|
            | path                           |
            | content  ---> parser input     |
            | size_bytes                     |
            | non_empty_line_count           |
            | sha256                         |
            +--------------------------------+

   ANY SECURITY FAILURE ---> RAISE TYPED EXCEPTION ---> STOP
```

Discovery identifies canonical candidates. Validation proves the boundary and
captures exact bytes. The next layer consumes those bytes without reopening the
path.

## Quick start

```python
from pathlib import Path

from core_engine.validation import discover_project_files, validate_file

project_root = Path("/absolute/path/to/project")

for file_path in discover_project_files(project_root, (".py", ".pyi")):
    snapshot = validate_file(file_path, project_root)
    parser_input = snapshot.content
    # Pass parser_input to the parser. Do not reopen snapshot.path.
```

Classify operational failures at the caller boundary:

```python
from core_engine.exceptions import ValidationError
from core_engine.validation import validate_file

try:
    snapshot = validate_file("src/app.py", project_root)
except ValidationError as error:
    reject_scan(str(error))
else:
    submit_to_parser(snapshot.content)
```

`reject_scan` and `submit_to_parser` are caller-owned placeholders, not package
functions.

## Public API summary

The authoritative exports are in [`__init__.py`](./__init__.py).

| Symbol | Purpose |
|---|---|
| `discover_project_files(...) -> list[str]` | Discover eligible canonical files deterministically. |
| `assert_file_bounds(...) -> str` | Apply containment, regular-file, and metadata-size preflight. |
| `read_file_snapshot(...) -> FileSnapshot` | Perform the authoritative descriptor-backed bounded read. |
| `validate_file(...) -> FileSnapshot` | Preferred single-file orchestration entry point. |
| `FileSnapshot` | Frozen record containing canonical path, raw bytes, size, line count, and SHA-256. |
| `MAX_FILE_SIZE_BYTES` | Default hard ceiling: `2_097_152` bytes (2 MiB). |
| `MAX_DISCOVERED_FILES` | Default discovery ceiling: `20_000` files. |
| `MAX_DISCOVERY_ENTRIES` | Default traversal ceiling: `200_000` entries. |
| `MAX_DISCOVERED_BYTES` | Default aggregate metadata ceiling: `536_870_912` bytes (512 MiB). |
| `DEFAULT_MAX_LINE_COUNT` | Default warning threshold: `1_000` non-empty lines. |

`check_file_existence()` remains a non-exported compatibility wrapper returning
a `FileSnapshot`; new code should use `validate_file()` or
`read_file_snapshot()`.

Exact signatures, parameter validation, return contracts, and caller-override
semantics are defined in [the API contract](./docs/CONTRACT.md#stable-public-api).

## Policy summary

- Relative files resolve against `root_dir`, never process CWD.
- Discovery output is canonical, duplicate-free, and deterministically sorted.
- Dependency, VCS, cache, editor, coverage, and build-output directories are
  excluded by default.
- `.github`, `.gitlab`, `docs`, `legacy`, `backup`, and ordinary dotfiles remain
  visible by default.
- Known binary, document, database, media, archive, and log suffixes are
  excluded before a language suffix allowlist is applied.
- A custom `excluded_dirs` collection replaces all defaults; it does not extend
  them.
- Only regular files are accepted.
- Discovery stops without a partial result when any aggregate budget is
  exceeded.
- A file exactly at the hard byte limit is accepted; a larger file is rejected.
- `max_line_count=0` disables the architectural warning.

The exact default lists and every edge-case decision are documented in
[`docs/CONTRACT.md`](./docs/CONTRACT.md).

## Failure model

Operational failures derive from `ValidationError`. Invalid caller configuration
uses `TypeError` or `ValueError`. Exceeding the advisory line threshold emits
`ArchitecturalQualityWarning` and still returns the snapshot.

The package never converts traversal, access, containment, type, size, missing
file, or file-mutation uncertainty into a successful partial result. See the
[exception decision table](./docs/SECURITY.md#exception-contract).

## Handoff to the next stage

The language detector/parser may rely on:

- bounded immutable `snapshot.content` bytes;
- a regular descriptor checked inside the project root;
- stable nonzero path/descriptor identity and metadata around the read;
- identical bytes across two bounded reads from the same descriptor;
- `snapshot.size_bytes == len(snapshot.content)`;
- `snapshot.sha256 == sha256(snapshot.content).hexdigest()`.

The next stage must still choose an encoding, detect language, validate syntax,
reject unsupported content, and bind caches to the snapshot digest and relevant
policy/parser versions. It must parse `snapshot.content`, not reopen the path.

The full handoff contract is in
[`docs/CONTRACT.md`](./docs/CONTRACT.md#contract-for-the-next-layer).

## Verification and closure

Latest closure verification on 2026-08-06:

- 92 tests passed on Linux with no skips, including file/directory symlinks and
  FIFO rejection;
- 92 tests discovered on Windows: 88 passed and 4 platform-unavailable
  link/FIFO cases were reported as skips;
- bytecode compilation, strict Pyright, focused Ruff, Bandit, `pip check`, and
  dependency vulnerability audit passed;
- the real `validation -> parsers -> CallGraph` integration path passed while
  all project mounts in Docker were read-only.

The preliminary-filtering scope is closed for continued development. A
read-only process/container boundary is still required against privileged mount
manipulation and hard CPU/deadline threats; this package is not a sandbox.

Commands, coverage, and the complete Definition of Done are in
[`docs/TESTING.md`](./docs/TESTING.md).

## Project references

- [Security assurance baseline](../../docs/security_assurance_baseline.md)
- [Line-count threshold rationale](../../docs/line_count_threshold_justification.md)
- [Security audit record](../../docs/security_audit_2026-08-05.md)

When documentation and executable behavior disagree, implementation and tests
are the immediate source of truth, and the documentation must be corrected in
the same change. Project-wide claims remain bounded by the security-assurance
baseline.
