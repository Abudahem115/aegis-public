# AEGis Patcher Layer

`core_engine/patchers` is the fourth engine layer. It consumes immutable facts
from validation, parsers, and verifiers and produces deterministic remediation
proposals, exact patched snapshots, bounded re-verification attempts, terminal
outcomes, and human-review decisions. The engine package never writes to a
project file and never imports `local/`.

The layer is closed for the reviewed Python profiles declared below. “Closed”
means the contracts, proposal strategies, retry ceiling, fail-closed outcome
classification, temporary-copy replay adapter, separate local functional gate,
HITL gate, final rescan/retest, rollback, and restricted local write path exist
and are tested. It does **not** mean every vulnerability has a
semantics-preserving automatic fix or that passing project tests prove all
runtime behavior.

## End-to-end flow

```text
Project
  |
  v
validation -> parsers/linking -> verifiers -> witnessed Finding
                                             |
                                             v
                                  PythonPatcherPlugin
                                  |                |
                                  | conservative   | fail-closed containment
                                  v                v
                                      PatchProposal
                                             |
                          immutable in-memory substitution
                                             |
                          ephemeral project copy (local/patching)
                                             |
               discovery -> validation -> parsers -> linking -> verification
                                             |
                                      PatchAttempt (1..3)
                                             |
                  +--------------------------+-------------------------+
                  |                                                    |
       VERIFIED_PENDING_APPROVAL                              ESCALATED_MANUAL
                  |
       Docker baseline + patched tests
                  |
          exact terminal approval
                  |
       source-set + path + pre-write test
                  |
          atomic host replacement
                  |
       final security scan + Docker test
                  |
          receipt or safe rollback
```

## Immutable contracts

| Contract | Meaning |
| --- | --- |
| `PatcherPlugin` | Versioned language plugin with a semantic SHA-256 and a pure `propose(...)` boundary. |
| `PatchProposal` | One AST-anchored substitution bound to the original `FileSnapshot`, `ProjectModule`, witnessed finding, baseline project result, source/target digests, strategy identity, and rationale. |
| `PatchAttempt` | Exact patched snapshot plus a full `ProjectVerificationResult`; its status is derived rather than trusted. |
| `PatchAttemptOutcome` | `VERIFIED`, `STILL_VIOLATING`, or `INCONCLUSIVE`. Partial/error/incomplete evidence can never become `VERIFIED`. |
| `PatchOutcome` | One terminal remediation journey. Verification stops retries; otherwise three attempts escalate to manual handling. |
| `PatchApprovalDecision` | Human `APPROVED`/`REJECTED` decision owning the complete verified outcome. The local layer permits creation only after a valid `PatchQualification`. The reviewer string is audit metadata; local OS permissions remain the actual host authorization boundary. |

All values are `frozen=True, slots=True`, identity-bearing, and validated by a
total `*_contract_error` function. Schema `0.2.0` binds nested evidence rather
than trusting copied identifiers.

## Python support matrix

| Finding profile | Conservative proposal | Deterministic containment | Full replay |
| --- | --- | --- | --- |
| local CWE-78 `os.system` | `shlex.quote` only when `shlex` is a trusted, unshadowed import; may remain `INCONCLUSIVE` because shell/platform context is not universally provable | replace the exact witnessed call expression with inert `None` | yes |
| interprocedural CWE-78 shell command | none claimed | replace the exact sink call with inert `None` | yes |
| local CWE-94 `eval` / `exec` | none claimed; no general semantics-preserving deterministic rewrite exists | replace the exact sink call with inert `None` | yes |

Containment deliberately changes behavior. It is offered because it
deterministically prevents the witnessed dangerous call, not because it
preserves application functionality. Its rationale states this explicitly,
and it cannot reach a real file without full-project `VERIFIED` evidence,
passing baseline/patched application tests, and human approval.

Unknown rules, versions, languages, malformed spans, unowned findings, and
unsupported source shapes yield no proposal. The plugin never guesses a byte
range.

## Security invariants

1. Proposal identity commits to baseline result, finding, module, rule,
   strategy, span, original bytes, replacement, and rationale.
2. The source span must be the exact Tree-sitter `call` node witnessed by the
   verifier.
3. Applying a proposal in the engine is memory-only and returns another
   immutable `FileSnapshot`.
4. Re-verification uses a temporary project tree and replays every implemented
   stage. Unchanged modules must retain their baseline hashes; the target module
   must match the exact patched hash.
5. `VERIFIED` requires `execution_status=COMPLETE`,
   `completeness=COMPLETE`, zero local findings, and zero interprocedural
   findings.
6. The retry bound is `MAX_PATCH_ATTEMPTS = 3`; uncertainty never downgrades to
   success.
7. `core_engine/patchers` performs no filesystem write. The only real write is
   `local/patching/apply_approved_patch.py`.
8. The local write rejects non-approved outcomes, non-interactive approval,
   missing/failed functional qualification, path escape/symlink traversal, a
   different source path, source-set drift, stale source bytes, or bytes
   different from the reverified snapshot.
9. Replacement is a same-directory atomic `os.replace`, followed by a complete
   project rescan and a final functional test. A final failure restores the
   original bytes when the target still owns the exact patched digest.
10. `core_engine` parses analyzed code but never imports or executes it.
    Project tests execute only in the local Docker boundary documented in
    `local/patching/README.md`.

## Source layout

```text
core_engine/patchers/
|-- contracts/                 immutable schemas, IDs, and validators
|-- registry/                  explicit language-plugin selection
|-- languages/python/          reviewed Python codemod strategies
|-- apply_patch_proposal_to_snapshot.py
|-- create_patch_attempt.py
|-- create_patch_outcome.py
`-- README.md

local/patching/                replay, Docker qualification, HITL, write/rollback
local/cli/run_patch_command.py public `aegis patch` controller
```

The repository-wide one-production-function-per-file rule applies to both
engine and local implementation.

## User operation

Preview is read-only:

```powershell
aegis patch C:\path\to\project
aegis patch . --format json
```

To apply one proposal, rerun in an interactive text terminal and select its
one-based index:

```powershell
aegis patch . --apply 1 --test-image python:3.12-slim
```

The CLI prints the complete proposal first. It then requires the exact phrase
`APPLY patch-proposal:<sha256>`. Redirected input/output and JSON mode cannot
apply. The image must already exist locally and contain the project's test
dependencies; AEGis never pulls it during apply. A successful write returns
before/after SHA-256 values plus final verification and functional evidence.
Immediate final-gate failure triggers bounded automatic restoration; Git
remains the durable rollback mechanism.

## Extension rule

Adding a language or remediation strategy requires a new stable strategy ID
and version, semantic plugin digest update, exact AST anchoring, honest
unsupported outcomes, adversarial contract tests, a real vulnerable fixture,
and a full replay proving the resulting classification. A strategy is not
accepted merely because the patched file parses or one finding disappears.

## Verification

The closure suite is `tests/unit/test_patcher_layer_closure.py`; live container
evidence is `tests/integration/test_docker_functional_patch_gate.py`;
foundational
schema and registry tests remain in `test_patcher_contracts.py`,
`test_patcher_registry.py`, and `test_python_shlex_quote_patcher_plugin.py`.
The current executable record is
`docs/evidence/patcher-functional-qualification-closure-2026-08-28.md`.
