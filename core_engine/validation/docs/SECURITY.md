# Validation Security Model

This document defines the security properties, failure behavior, platform
assumptions, and known limits of `core_engine.validation`. Read the package
[README](../README.md) first and use [CONTRACT.md](./CONTRACT.md) for exact API
semantics.

## Security objective

The layer must prevent an apparently successful preliminary scan from:

- accepting a path outside the declared project root;
- silently omitting an unexcluded subtree after traversal failure;
- blocking on or consuming an unsafe filesystem object;
- reading more bytes than the configured hard limit;
- returning bytes from a file object different from the one validated;
- presenting a warning or uncertain result as a security verdict.

The output is safe bounded parser input under these guarantees. It is not proof
that the source content is non-malicious or vulnerability-free.

## Security invariants

| Invariant | Enforcement |
|---|---|
| Existing declared root is mandatory | Empty, missing, and non-directory roots are rejected. |
| Relative files cannot depend on process CWD | Candidate files are joined to the canonical declared root. |
| Candidate must stay inside root | `realpath`, `commonpath`, and normalized comparison; incompatible drives fail closed. |
| Discovery cannot silently become partial | Incremental `os.scandir` errors raise `ProjectDiscoveryError`. |
| Discovery cannot preload an unbounded directory | Entry budget is enforced during iterator consumption, before storing the over-limit entry. |
| Aggregate work is bounded | Positive file-count, entry-count, and eligible-byte ceilings fail with `ProjectDiscoveryLimitError`. |
| Unsafe objects are not parser input | Path and descriptor metadata must represent a regular file. |
| Unexcluded directory links cannot hide subtrees | Directory symlinks and junctions fail the scan even for internal targets. |
| Escaping file links are rejected | An external canonical target raises `PathTraversalError`. |
| Byte consumption is bounded | Preflight metadata, descriptor size, and limit-plus-one sentinel read. |
| Path replacement is detected | Descriptor identity is compared with pathname identity before and after reading. |
| Mid-read changes are rejected | Identity, size, modification/change metadata, captured length, and a same-descriptor verification reread must remain consistent. |
| Parser receives validated bytes | Snapshot bytes are returned from the descriptor-backed read; reopening is forbidden. |
| Results are reproducible | Canonical paths are deduplicated and deterministically sorted. |
| Uncertainty does not pass | Operational uncertainty raises a typed failure rather than partial success. |

## Descriptor and TOCTOU strategy

`assert_file_bounds()` is intentionally only a preflight. A pathname-only check
cannot close the time-of-check/time-of-use gap.

The authoritative operation is `read_file_snapshot()`:

1. open one descriptor;
2. validate the descriptor type and size;
3. compare pathname identity with descriptor identity;
4. read the bounded bytes from that descriptor;
5. verify descriptor identity and metadata did not change;
6. compare captured length to final descriptor size;
7. seek and repeat the bounded read through the same descriptor, requiring
   identical content;
8. verify descriptor metadata and pathname identity again;
9. return the first captured bytes.

Downstream code that reopens `snapshot.path` discards this guarantee and creates
a new race. `snapshot.content` is the only supported parser input.

## Link and traversal policy

- Cross-root candidates fail with `PathTraversalError`.
- Paths on incompatible Windows drives fail containment.
- An unexcluded directory symlink or junction fails discovery because following
  it would introduce cycle, escape, and completeness ambiguity.
- An external file link fails containment.
- An internal regular-file link resolves to the canonical in-root target.
- Multiple names resolving to the same target collapse to one canonical result.
- A directory whose basename is explicitly excluded is never traversed; a link
  under that excluded basename is treated as excluded input rather than scan
  content.

Policy exclusions are part of the scan-coverage boundary and must be reviewed
as security policy, not treated as performance-only configuration.

## Resource-exhaustion controls

Default controls:

| Control | Default |
|---|---:|
| Hard file ceiling | 2,097,152 bytes (2 MiB) |
| Unique eligible files | 20,000 |
| Enumerated directory entries | 200,000 |
| Aggregate eligible-file metadata size | 536,870,912 bytes (512 MiB) |
| Read chunk | 65,536 bytes |
| Overflow detection | Limit plus one sentinel byte |
| Stable-content verification | Two bounded reads from the same descriptor |
| Architectural warning | More than 1,000 non-empty physical lines |

The byte limit is enforced through path metadata when available, descriptor
metadata before reading, and actual bytes during reading. The line threshold is
warning-only and is not a memory-security boundary.

File-count, entry-count, and aggregate metadata-byte budgets are enforced here.
The parser layer rechecks aggregate **actual snapshot bytes**. This layer does
not enforce a wall-clock deadline, CPU quota, or process-memory quota; those
remain process/container responsibilities.

## Platform behavior

The descriptor open always requests `O_RDONLY` and conditionally includes every
flag exposed by the running platform:

```text
O_BINARY
O_CLOEXEC
O_NOINHERIT
O_NONBLOCK
O_NOFOLLOW
```

Security does not depend on all platforms providing all flags. Containment,
regular type, identity, metadata, and size are independently checked around the
read. `O_NOFOLLOW` adds protection where supported.

Platform considerations:

- Windows symbolic-link creation can require Developer Mode or elevated
  privilege.
- Windows junctions are detected when `os.path.isjunction` is available.
- Network filesystems may expose weaker or unusual inode/metadata behavior.
- On platforms without stable nonzero file identity, validation fails closed;
  it does not substitute type/size/time as identity.
- On Windows, `ctime` may represent creation time rather than mutation time;
  the verification reread covers same-size content changes that restore
  `mtime` during the validation window.
- Privileged concurrent mount manipulation is outside the guarantee of a
  pathname/descriptor layer alone.

AEGis still requires an ephemeral read-only sandbox mount for the full threat
model. This package is one defense layer, not a sandbox replacement.

## Exception contract

Operational failures derive from `ValidationError`, which derives from
`AEGisBaseException`. Invalid caller configuration uses standard `TypeError` or
`ValueError`. Architectural size produces a warning.

| Type | Trigger | Caller response |
|---|---|---|
| `InvalidTargetDirectoryError` | Discovery root is missing or not a directory. | Correct target; do not continue. |
| `ProjectDiscoveryError` | Traversal is incomplete, a directory link hides a subtree, or a discovered path cannot be inspected. | Fail the scan and report the path. |
| `ProjectDiscoveryLimitError` | Entry, unique-file, or aggregate-byte discovery budget is exceeded. | Reject or explicitly review a tighter/wider policy; never use a partial list. |
| `PathTraversalError` | Candidate or canonical link target escapes root. | Fail as a boundary violation. |
| `InvalidFileTypeError` | Path or descriptor is not a regular file. | Reject input. |
| `FileSizeBoundaryError` | Metadata or read bytes exceed the hard ceiling. | Reject or apply an explicitly reviewed policy change. |
| `TargetFileMissingError` | Authoritative open cannot find the target. | Refresh discovery or fail scan. |
| `FileAccessDeniedError` | Metadata inspection, open, or identity recheck fails at OS/access level. | Fix access or fail scan. |
| `FileChangedDuringValidationError` | Path, identity, size, or modification metadata changes around reading. | Discard and optionally retry through a bounded caller policy. |
| `ArchitecturalQualityWarning` | Non-empty line count exceeds advisory threshold. | Continue if policy allows; record for review. |
| `TypeError` | Caller configuration has the wrong runtime type. | Fix caller/configuration. |
| `ValueError` | Caller configuration is empty, out of range, or structurally invalid. | Fix caller/configuration. |

Rules for callers:

- never downgrade a `ValidationError` to successful or partial discovery;
- never parse bytes from a failed operation;
- discard all output after `FileChangedDuringValidationError`;
- if mutation is retried, use a bounded retry count owned by orchestration;
- do not catch an architectural warning as though it were a vulnerability;
- preserve the typed exception and relevant path details in audit output without
  leaking unrelated sensitive content.

## Encoding and content boundary

The snapshot preserves raw bytes. For the advisory line count only, bytes are
decoded with UTF-8 replacement mode and split into physical lines. Therefore:

- invalid UTF-8 is not rejected here;
- replacement characters do not modify the snapshot bytes;
- no source-encoding guarantee is made;
- no syntax or language guarantee is made;
- extension filtering is not MIME or content inspection.

The parser owns strict decoding, grammar selection, syntax validation, and
unsupported-content errors.

## Known limitations

- Fixed suffix filtering cannot identify disguised or extensionless binaries.
- Archives and document containers are excluded rather than inspected.
- Discovery aggregate bytes are metadata estimates; authoritative per-file and
  parser aggregate checks still apply to captured bytes.
- Line count is not cyclomatic complexity, parser complexity, or solver cost.
- Inode/metadata identity checks depend on filesystem semantics.
- A privileged adversary able to mutate mounts may exceed this layer's threat
  boundary; read-only sandbox mounts remain required.
- The package does not enforce deadlines or bounded retries.
- Cache identity and parser/policy version binding belong downstream.
- Windows link/FIFO cases can be unavailable without appropriate platform
  support; the 2026-08-06 Linux closure run executed all such cases.

## Security change review

The following changes require explicit security review:

- adding a default excluded directory or suffix;
- allowing a previously excluded content type;
- changing link/junction behavior;
- weakening a fail-closed exception into partial success;
- increasing byte or aggregate resource limits;
- changing canonicalization or identity comparison;
- permitting downstream pathname reopening;
- changing warning-only behavior into a security verdict.

Every security behavior change must update implementation, tests, the package
README, this document, and the project-wide assurance baseline when applicable.

## Normative references

- [Project security assurance baseline](../../../docs/security_assurance_baseline.md)
- [Line-count threshold rationale](../../../docs/line_count_threshold_justification.md)
- [Security audit record](../../../docs/security_audit_2026-08-05.md)
- [API and policy contract](./CONTRACT.md)
- [Verification and release gates](./TESTING.md)
