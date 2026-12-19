# Validation Contract

This document defines the exact behavioral contract of the preliminary
filtering layer. Start with the package [README](../README.md) for the workflow
and quick usage.

## Scope boundary

The validation layer is responsible for safe deterministic discovery and
bounded byte capture. It validates filesystem boundaries and resource policy;
it does not validate source-code semantics.

Included responsibilities:

1. Caller input and resource-policy validation.
2. Fail-closed project traversal.
3. Hard file-count, entry-count, and aggregate-byte discovery budgets.
4. Deterministic directory and filename-suffix filtering.
5. Project-root containment.
6. Regular-file enforcement.
7. Hard size enforcement before and during reading.
8. Path/descriptor identity, metadata, and stable-content checks around reading.
9. Immutable byte snapshots with SHA-256 identity.
10. Advisory non-empty-line threshold warnings.

Excluded responsibilities:

- programming-language detection;
- parser encoding decisions or UTF-8 validity guarantees;
- syntax, AST, CFG, call-graph, or taint analysis;
- CWE decisions, SMT/Z3 proofs, or remediation;
- source, hook, macro, build, or dependency execution;
- MIME/content detection and archive/container inspection;
- process, network, CPU, memory, or Docker isolation;
- cache lifecycle and parser-version identity.

Successful validation therefore means “eligible bounded bytes captured under
this contract,” not “safe source code.”

## Stable public API

The package-root exports in [`../__init__.py`](../__init__.py) are the stable
surface. Downstream code should not import private modules beginning with `_`.

### `discover_project_files`

```python
discover_project_files(
    target_dir: str | os.PathLike[str],
    allowed_extensions: tuple[str, ...] | None = None,
    *,
    excluded_dirs: Collection[str] | None = None,
    max_files: int = 20_000,
    max_entries: int = 200_000,
    max_total_bytes: int = 536_870_912,
) -> list[str]
```

Discovers eligible regular files below an existing directory.

Parameters:

| Parameter | Contract |
|---|---|
| `target_dir` | Non-empty text path or `os.PathLike[str]` to an existing directory. |
| `allowed_extensions` | `None`, or a non-empty tuple of non-empty, NUL-free, case-fold-unique strings. Matching is case-insensitive and uses `str.endswith`. |
| `excluded_dirs` | `None`, or a collection of non-empty NUL-free directory basenames. Strings/bytes, paths, `.` and `..` are invalid. |
| `max_files` | Positive non-boolean integer; maximum unique eligible files. |
| `max_entries` | Positive non-boolean integer; maximum directory entries enumerated, including excluded entries. |
| `max_total_bytes` | Positive non-boolean integer; maximum summed metadata size of unique eligible files. |

Return contract:

- canonical normalized real paths;
- regular files only;
- duplicate canonical targets removed;
- deterministic ordering by `(path.casefold(), path)`;
- `[]` when complete traversal finds no eligible files;
- no partial list when any unexcluded subtree cannot be examined safely.
- no partial list when any aggregate budget is exceeded.

Directory entries are consumed incrementally with `os.scandir`. The
`max_entries` check occurs while iterating, before storing the over-limit entry;
it therefore prevents a single huge directory from being preloaded before the
budget can act. Aggregate byte size is a discovery gate based on metadata; the
authoritative read still applies the per-file hard limit and the parser
orchestrator independently validates actual snapshot bytes.

Policy ordering:

1. exclude matching directory basenames;
2. reject unsafe unexcluded directory links/junctions;
3. reject fixed excluded filename suffixes;
4. apply optional caller suffix allowlist;
5. prove canonical file containment and regular type;
6. enforce unique-file and aggregate-byte budgets;
7. deduplicate and sort canonical paths.

Caller overrides:

- `allowed_extensions=None` accepts all files not rejected by fixed suffixes;
- an empty tuple is invalid and does not mean “accept nothing”;
- values do not have to begin with `.`, because they are suffixes rather than a
  parsed extension data type;
- a fixed excluded suffix cannot be re-enabled through `allowed_extensions`;
- supplied `excluded_dirs` **replaces** the full default set;
- an empty `excluded_dirs` collection disables all default directory
  exclusions and requires an explicit security/performance decision.

### `assert_file_bounds`

```python
assert_file_bounds(
    file_path: str | os.PathLike[str],
    root_dir: str | os.PathLike[str],
    max_size_bytes: int = 2_097_152,
    max_line_count: int = 1_000,
) -> str
```

Applies a cheap containment, type, and metadata-size preflight and returns the
canonical path for the authoritative open.

The operation validates:

- non-empty text path inputs;
- an existing directory root;
- relative file resolution against the canonical root;
- canonical containment using `realpath`, `commonpath`, and normalized case;
- regular-file type when the target exists;
- metadata size when the target exists;
- valid resource-policy types and ranges.

Limit rules:

- `bool` is rejected even though it is an `int` subclass;
- `max_size_bytes` must be greater than zero;
- `max_line_count` must be zero or greater;
- an exact byte-boundary match is accepted;
- one byte above the boundary is rejected.

An in-root missing target passes this preflight because authoritative existence
belongs to the open operation. The returned path is not safe parser input by
itself and must not be reopened by downstream consumers.

### `read_file_snapshot`

```python
read_file_snapshot(
    real_path: str | os.PathLike[str],
    root_dir: str | os.PathLike[str],
    max_size_bytes: int = 2_097_152,
) -> FileSnapshot
```

Performs the authoritative existence check and bounded descriptor-backed read.

Execution order:

1. Validate and resolve root and candidate paths.
2. Prove containment again.
3. Open with `O_RDONLY` and every supported hardening flag from `O_BINARY`,
   `O_CLOEXEC`, `O_NOINHERIT`, `O_NONBLOCK`, and `O_NOFOLLOW`.
4. `fstat` the descriptor and require regular-file type.
5. Reject a metadata size above the limit.
6. Compare pathname identity with descriptor identity.
7. Read in 65,536-byte chunks up to limit plus one sentinel byte.
8. `fstat` again and compare identity, size, modification time, and change
   time.
9. Require captured byte length to equal final descriptor size.
10. Seek and perform a second bounded read through the same descriptor; require
    byte-for-byte equality to catch same-size writes on platforms where change
    time is not mutation-sensitive.
11. Recheck descriptor metadata and pathname identity again.
12. Calculate non-empty-line count and SHA-256.
13. Return `FileSnapshot`.

The operation has no internal retry loop. A caller may retry a
`FileChangedDuringValidationError` only through a bounded orchestration policy.

### `validate_file`

```python
validate_file(
    file_path: str | os.PathLike[str],
    root_dir: str | os.PathLike[str],
    max_size_bytes: int = 2_097_152,
    max_line_count: int = 1_000,
) -> FileSnapshot
```

Preferred single-file entry point. It executes:

```text
assert_file_bounds()
        |
        v
read_file_snapshot()
        |
        v
architectural line warning
        |
        v
FileSnapshot
```

Line-policy rules:

- count only physical lines containing non-whitespace content;
- warn only when the count is strictly greater than the threshold;
- return the snapshot after warning;
- `max_line_count=0` disables the warning;
- never interpret this warning as a vulnerability or parser-failure verdict.

### `FileSnapshot`

`FileSnapshot` is a frozen, slotted data class. `content` is immutable `bytes`.

| Field | Type | Contract |
|---|---|---|
| `path` | `str` | Canonical path checked against the descriptor around the read. |
| `content` | `bytes` | Exact bounded descriptor bytes and the only supported parser input. |
| `size_bytes` | `int` | Captured byte length, verified against final descriptor size. |
| `non_empty_line_count` | `int` | Non-whitespace physical lines after replacement-mode UTF-8 decoding for counting only. |
| `sha256` | `str` | Lowercase hexadecimal SHA-256 digest of `content`. |

Line counting uses `content.decode("utf-8", errors="replace")`. It never changes
`content`, validates no source encoding, and raises no `EncodingParseError`.
Encoding enforcement belongs to the parser.

### Public constants

| Constant | Value | Contract |
|---|---:|---|
| `MAX_FILE_SIZE_BYTES` | `2_097_152` | Default hard ceiling of 2 MiB. |
| `MAX_DISCOVERED_FILES` | `20_000` | Default maximum unique eligible files. |
| `MAX_DISCOVERY_ENTRIES` | `200_000` | Default maximum enumerated entries. |
| `MAX_DISCOVERED_BYTES` | `536_870_912` | Default aggregate eligible-file metadata size (512 MiB). |
| `DEFAULT_MAX_LINE_COUNT` | `1_000` | Default advisory non-empty-line threshold. |

`READ_CHUNK_BYTES = 65_536` is internal and not a package-root export.

### Compatibility wrapper

`check_file_existence()` is a safe wrapper around `read_file_snapshot()` and
returns a `FileSnapshot`, not a boolean. It is intentionally absent from package
`__all__`. Existing direct-module callers remain compatible; new callers should
use `validate_file()` or the exported `read_file_snapshot()`.

## Default discovery policy

### Excluded directory basenames

Matched case-insensitively at every tree level:

```text
.git          .svn          .hg           .venv
venv          env           node_modules  vendor
build         dist          out           target
__pycache__   .cache        .next         .nuxt
.gradle       coverage      htmlcov       .pytest_cache
.mypy_cache   .ruff_cache   .tox          .idea
.vscode       .settings
```

These target VCS, dependencies, caches, editor state, generated output, and
coverage data. `.github`, `.gitlab`, `docs`, `legacy`, `backup`, and ordinary
dotfiles remain visible unless caller policy excludes them.

An excluded directory is not traversed. A link or junction whose basename is
already excluded is treated as excluded input and is not inspected as scan
content.

### Excluded filename suffixes

Matched case-insensitively before the optional caller allowlist:

```text
.pyc  .pyo  .pyd  .so   .dll  .exe  .bin
.db   .sqlite  .sqlite3  .db-journal
.docx .xlsx .pdf  .pptx  .psd  .indd .fig
.png  .jpg  .jpeg .gif
.mp4  .avi  .mov  .mp3   .wav
.zip  .tar  .gz   .7z
.log  .ds_store
```

This is not MIME or content-signature detection. Extensionless binaries and
unknown binary suffixes can reach the snapshot boundary as raw bytes; the next
layer must reject unsupported content.

## Edge-case decisions

| Case | Decision |
|---|---|
| Empty path/root | Reject caller configuration. |
| `bytes` path | Reject; accept only text paths and `os.PathLike[str]`. |
| Relative file | Resolve against `root_dir`, not process CWD. |
| Different Windows drive | Containment comparison fails closed. |
| Missing target at preflight | Return canonical path; authoritative open decides existence. |
| Missing target at open | Raise `TargetFileMissingError`. |
| Directory, FIFO, socket, or device | Raise `InvalidFileTypeError`. |
| Exact hard byte limit | Accept. |
| Size above hard limit | Raise `FileSizeBoundaryError`. |
| Growth beyond limit during read | Sentinel byte detects and rejects. |
| Shrink, growth, disappearance, or replacement during validation | Raise `FileChangedDuringValidationError`. |
| Permission/OS access failure | Raise `FileAccessDeniedError` or discovery failure according to stage. |
| `allowed_extensions=None` | Accept all non-fixed-excluded suffixes. |
| `allowed_extensions=()` | Reject invalid configuration. |
| Uppercase suffix such as `.PY` | Match case-insensitively. |
| `excluded_dirs=None` | Use defaults. |
| `excluded_dirs=set()` | Replace defaults with no directory exclusions. |
| Traversal cannot inspect a subtree | Fail the complete discovery operation. |
| Entry/file/aggregate-byte budget exceeded | Raise `ProjectDiscoveryLimitError`; return no partial list. |
| Unexcluded internal directory symlink/junction | Fail because it would otherwise be an unscanned subtree. |
| External file/directory link | Raise `PathTraversalError`. |
| Internal regular-file link | Canonicalize to the in-root target; deduplicate identical targets. |
| No eligible files | Return `[]` after complete traversal. |
| Invalid UTF-8 | Preserve bytes; replace invalid sequences only for line counting. |
| Count exceeds line threshold | Warn and return snapshot. |
| `max_line_count=0` | Disable warning. |

## Module responsibility map

### Public operations

| Module | Responsibility |
|---|---|
| `__init__.py` | Stable exports only. |
| `discover_project_files.py` | Deterministic fail-closed discovery. |
| `assert_file_bounds.py` | Containment and metadata preflight. |
| `read_file_snapshot.py` | Authoritative descriptor-backed read. |
| `validate_file.py` | Preferred orchestration and warning emission. |

### Data, policy, and compatibility

| Module | Responsibility |
|---|---|
| `constants.py` | Limits and default exclusions. |
| `path_types.py` | Shared text-path type alias. |
| `file_snapshot.py` | Immutable snapshot data contract. |
| `is_path_within_root.py` | Package-level containment utility. |
| `check_file_existence.py` | Non-exported compatibility wrapper. |

### Private helpers

| Module | Responsibility |
|---|---|
| `_coerce_path.py` | Normalize text-path input. |
| `_validate_limits.py` | Validate byte/line policies. |
| `_normalize_extensions.py` | Validate and case-fold allowed suffixes. |
| `_normalize_excluded_dirs.py` | Validate and case-fold excluded basenames. |
| `_directory_entry_sort_key.py` | Stable ordering of bounded `scandir` entries. |
| `_path_sort_key.py` | Stable case-insensitive ordering. |
| `_open_flags.py` | Strongest available read-only flags. |
| `_same_file_identity.py` | Descriptor/path identity comparison. |
| `_same_file_metadata.py` | Size, modification-time, and change-time comparison. |
| `_raise_if_path_changed.py` | Containment and identity recheck. |
| `_read_bounded.py` | Chunked read with overflow sentinel. |
| `_verify_stable_reread.py` | Byte-for-byte verification through the same descriptor. |
| `_validate_discovery_limits.py` | Aggregate discovery-policy validation. |
| `_warn_if_architecturally_large.py` | Non-fatal line warning. |

## Contract for the next layer

The language detector/parser may rely on:

- `snapshot.content` is bounded immutable `bytes`;
- the open descriptor represented a regular file;
- the canonical path remained inside the root during validation;
- descriptor identity, size, modification/change metadata, and a byte-for-byte
  verification reread were checked around the read;
- `snapshot.size_bytes == len(snapshot.content)`;
- `snapshot.sha256 == sha256(snapshot.content).hexdigest()`;
- operational uncertainty raised an exception instead of returning partial
  success.

The next layer must:

- select and enforce source encoding;
- detect language and supported grammar;
- reject unsupported binary content and invalid syntax;
- parse `snapshot.content` without reopening `snapshot.path`;
- bind cached parser output to snapshot digest plus parser/policy versions;
- preserve relevant upstream coverage exclusions in scan metadata.

## Change rules

Every behavior change must update implementation, tests, and documentation in
the same change. New package-root symbols require an explicit `__all__` decision.
New exclusions require security review because each exclusion reduces coverage.
Resource-limit increases require evidence that parser and sandbox budgets remain
safe.

Security and failure guarantees are defined in [SECURITY.md](./SECURITY.md).
Verification and closure gates are defined in [TESTING.md](./TESTING.md).
