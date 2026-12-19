# Local Patching Boundary

`local/patching` owns the mutable and executable part of reviewed remediation.
The engine creates immutable proposal and security-reverification evidence;
this package adds isolated application tests, captures explicit terminal
approval, performs the only permitted project-file replacement, and verifies
the real written project again.

## Complete apply flow

```text
core PatchProposal
      |
      v
temporary validated source tree
      -> discovery / validation / parsing / linking / verification
      -> security-verified PatchOutcome
      |
      v
Docker functional qualification
      -> baseline project tests
      -> same image ID + patched-file overlay tests
      -> QUALIFIED only when both pass and at least one test exists
      -> if no unittest exists, confirmed temporary behavior examples may
         qualify a narrowly supported top-level Python function instead
      |
      v
exact proposal-bound HITL phrase
      -> full validated source-set drift check
      -> immediate patched-overlay test
      -> atomic file replacement
      -> final full security scan
      -> final tests on the real written project
      |
      +--> all pass: AppliedPatch receipt
      `--> failure: restore original bytes when the target is unchanged
```

Security and functional states are deliberately separate. A core
`VERIFIED_PENDING_APPROVAL` outcome means the modeled security finding was
removed under complete verifier evidence. It is not apply-ready until a local
`PatchQualification` reaches `QUALIFIED`.

## Functional-test contract

The Python-first runner uses `unittest` discovery below `tests/` with pattern
`test*.py`. It returns one of four explicit states:

| Status | Meaning | Apply allowed |
| --- | --- | --- |
| `PASSED` | At least one discovered test ran successfully. | only when both baseline and patched runs pass |
| `FAILED` | At least one discovered test ran and the suite failed. | no |
| `NOT_RUN` | No test was discovered, or the patched run was skipped after baseline failure. | no |
| `ERROR` | Docker, image, dependency, timeout, OOM, or runner execution failed. | no |

Passing tests are bounded regression evidence, not proof that all application
behavior is preserved. Their strength depends on project test quality and
coverage. A project using pytest or another runner can provide a compatible
unittest surface, use the narrow confirmed-example fallback below where
supported, or wait for a separately versioned runner plugin; AEGis never
silently treats an unsupported runner as success.

### Projects without unittests

The interactive `aegis scan PROJECT --fix` walk may offer a restricted fallback
after Docker reports no discovered unittest. AEGis identifies the synchronous,
undecorated, top-level Python function containing the patch. It asks the person
to describe the intended behavior and supply **2–10 distinct concrete JSON
input/output examples**. AEGis displays the examples and their SHA-256 before
asking for an exact confirmation phrase. It does not infer expected behavior
or claim that a function has a particular purpose merely from its name.

The examples are declarative data, not Python test code. AEGis mounts their
canonical JSON bytes read-only from an automatically deleted host temporary
directory; it never creates a `tests/` folder or other test file in the
project. The trusted runner invokes the same function and checks exact
JSON-serializable return values in the locked-down container. On the baseline
it also requires at least one example to execute the original patch line.
Baseline, patched overlay, pre-write, and final runs use the same examples
digest, runner identity, and content-addressed Docker image ID. A mismatch,
failed example, missing confirmation, unsupported function shape, or Docker
error blocks the write. Existing unittest behavior is unchanged.

This fallback supports only those direct function calls whose expected
returns can be represented as JSON. Methods, async/decorated functions,
module-level patches, complex fixtures, package-specific import setup,
external services, and non-deterministic outputs are not silently treated as
covered. Even when the examples pass, they establish only the behavior the
person specified for those inputs. They are not exhaustive functional proof;
the security re-scan and exact human patch approval remain separate gates.

## Docker isolation policy

Application code is never executed by the trusted host Python process. Every
functional run uses a preloaded local Linux image and resolves its immutable
`sha256:` image ID before execution. The baseline, patched, pre-write, and
final runs are required to use that same ID.

Docker routing is also local-only: AEGis removes inherited `DOCKER_HOST`,
`DOCKER_CONTEXT`, TLS, and certificate overrides, accepts only `npipe://` or
`unix://` endpoints, and rejects TCP/SSH before image inspection. This policy
is shared with the M23 full-scan container boundary through `local/docker`.

The container policy is fixed:

- no network (`--network none`);
- read-only container root and read-only project bind mount;
- the patched candidate is a second read-only single-file overlay;
- all Linux capabilities dropped and `no-new-privileges` enabled;
- UID/GID `65534:65534`, bounded PIDs, memory, CPU, and wall time;
- a small private `tmpfs` at `/aegis-tmp`;
- no Docker socket, host home, credentials, or writable project mount;
- fixed `python -I` runner entry point, no shell, and no project-controlled
  stdout/stderr used as evidence.

`--test-image IMAGE` selects a preloaded local image. AEGis never pulls an
image during patch application. The default is `python:3.12-slim`; projects
with third-party dependencies should provide their own already-built image:

```powershell
aegis patch C:\path\to\project --apply 1 --test-image my-project-tests:locked
```

If Docker is unavailable or the image is absent, qualification returns
`ERROR` and no approval prompt or write occurs.

## Write and rollback invariants

`apply_approved_patch` rejects:

- malformed, rejected, security-incomplete, or functionally unqualified
  evidence;
- a project root, target path, outcome, or image different from qualification;
- path escape, symlink traversal, stale target bytes, or any validated source
  drift after qualification;
- bytes different from the snapshot that passed security replay;
- failure of the immediate pre-write patched test;
- a final source-set mismatch, security finding/incompleteness, failed test,
  image mismatch, or target change during final verification.

Replacement uses a flushed same-directory temporary file and atomic
`os.replace`. If a post-write gate fails and the target still has AEGis's exact
patched digest, the original bytes are restored atomically and verified. If an
external process changed the target concurrently, AEGis refuses to overwrite
that newer state and reports that automatic rollback was unsafe.

Git remains the durable history and user-controlled revert mechanism; the
automatic rollback is only an immediate failure recovery boundary.

## Source map

- `run_patch_preview.py`: security-only proposal preview and full replay;
- `qualify_patch_for_application.py`: baseline/patched Docker gate;
- `run_docker_functional_test.py`: fixed Docker lifecycle and isolation;
- `docker_unittest_runner.py`: trusted outcome-only in-container runner;
- `create_behavior_contract.py` / `identify_contract_target.py`: bounded,
  explicit example contract for the no-unittest path;
- `run_contract_cases.py`: outcome-only Docker execution of confirmed examples;
- `patch_qualification*.py`: immutable qualification, identity, and contract;
- `frontend_source_set_sha256.py`: complete validated-source drift identity;
- `create_local_patch_approval.py`: exact terminal-bound HITL decision;
- `apply_approved_patch.py`: pre-write gates, atomic write, final scan/test,
  and rollback;
- `atomic_replace_file.py`: the single low-level replacement primitive.

The repository-wide one-production-function-per-file test covers this package.

## Executable evidence

- `tests/unit/test_patcher_layer_closure.py` covers contract forgery, functional
  failure, Docker policy argv, stale state, rejection, final rollback, and
  successful final scan/test behavior with deterministic test doubles.
- `tests/integration/test_docker_functional_patch_gate.py` is an opt-in live
  Docker test. It proves no-tests is not success, behavior-changing overlay
  failure is detected, and a real CWE-78 patch is written, rescanned, and
  retested end to end.

Run the live boundary explicitly:

```powershell
$env:AEGIS_RUN_DOCKER_TESTS = "1"
python -m unittest tests.integration.test_docker_functional_patch_gate -v
```
