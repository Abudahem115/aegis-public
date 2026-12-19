# Development-only project taint tracking

This is a **development-candidate increment**, not completed project-wide
security verification. It may be integrated only under the repository's
declared-development workflow. The signed benchmark candidate, its results,
rule manifests and human-review labels remain unchanged.

## What it does

`track_python_project_taint(modules, policies)` consumes validated
`(FileSnapshot, ProjectModule)` pairs and explicitly selected `TaintPolicy`
objects. It reuses the existing linker, CFG, data flow, argument mapping,
return mapping and bounded multi-hop engine. Shared facts are immutable;
each policy gets separate local taint, forward/return seeds and a worklist.

The entry point is:

```python
from core_engine.verifiers.languages.python.track_python_project_taint import (
    track_python_project_taint,
)
```

The missing distinction in the previous wiring was between a **carrier call**
and a **security sink**. Forward seed creation consumes local taint flow at
selected argument boundaries. Selecting only final sink names can miss ordinary
functions passing data onward. This increment derives an internal transport
policy containing resolved project argument-boundary targets, without changing
the original source targets or requested security sink set.

`PolicyTaintTrackingResult` retains both policies and all raw intermediate
evidence. `terminal_flows` is the exhaustive, ordered subset of multi-hop flows
matching the original policy's targets. A carrier does not become a new security
sink merely because its arguments were observed. Argument indices are retained;
rule-specific dangerous-argument selection belongs to the next security bridge.

## Contract and limitations

- Snapshot/IR provenance is validated before CFG construction. The verifier
  reads snapshot bytes, never imports the scanned code or reopens source files.
- Input order and policy order do not change the resulting evidence or digest.
- The outer digest includes module hashes, linked-graph identity, both policies,
  all retained analyses and limitations. It is a consistency identifier, **not
  a signature or a proof of authenticity**. There is no external report or
  deserialization protocol in this increment.
- The Python acceptance boundary independently rebuilds every requested policy
  from the retained snapshots and neutral project facts. Terminal omission,
  nested forward/multi-hop evidence deletion, uncertainty downgrades, mixed
  policy provenance, changed source identity, or removal of mandatory
  limitations must fail validation even after all affected IDs are recomputed.
- At most eight policies per invocation. Existing hard budgets still apply,
  including 1,000 expanded transport targets and multi-hop depth three. Budget
  exhaustion is an explicit error or retained partial analysis, never silent
  truncation or permission to claim safety.
- An empty flow set is **not SAFE**, nor evidence of complete coverage. Dynamic
  dispatch, unresolved links, aliases, source/sink identity, module execution
  reachability and path feasibility have not gained new proofs here.
- Dynamic-code semantic uncertainty is preserved. An `exec` trace may be PARTIAL
  and still be useful structural evidence. It must not be promoted to SAT.

This API deliberately has **no Finding, solver outcome, or project security
verdict**. It does not replace `PythonProjectVerifier`, remove its one-
interprocedural-rule restriction, change `aegis scan`, or expand the frozen
CWE-94 manifest. Multiple policies being traced is not yet multiple security
rules being verified. No patching change has been made.

## Tests and next gates

`tests/unit/test_project_taint_tracking.py` uses independent development
fixtures, never the unfrozen benchmark corpus. It exercises function-local and
module-level sources, two forward boundaries across package files, return-then-
forward propagation, overwrite/literal controls, isolated policies, determinism,
depth limits, provenance tampering and a real discovery/validation integration.

From this worktree on the current machine:

```powershell
& C:\Projects\aegis-workspace\.venv\Scripts\python.exe -B -m unittest tests.unit.test_project_taint_tracking -v
& C:\Projects\aegis-workspace\.venv\Scripts\pyright.exe --venvpath C:\Projects\aegis-workspace
```

Next, build a genuine code-execution evidence bridge: prove source and sink
identity and dangerous argument position, then compose relevant path constraints
across the call chain. Do not manufacture subprocess evidence or reinterpret
shell quoting as a code-execution neutralizer. Integrate independent rule results
into a newly versioned project-verification/CLI contract only after those proofs
and regression tests pass.

Patch acceptance remains a separate gate: security reanalysis plus functional
and integration tests in isolation, and refusal/uncertainty when evidence is
insufficient. Passing bounded tests is not universal behavioral equivalence.

## Verification — 2026-09-03

- 23 new tracking tests pass, including the refusal of a missing requested
  policy after rehashing. No test relies on an empty candidate set as proof.
- Combined validation/parsers/verifier/rule-SDK regression: 509 tests run,
  505 passed, four skipped, zero failures (44.384 seconds). This was the
  30 relevant unit-test modules, not the entire benchmark/release test suite.
- Ruff over `core_engine local tests`: passed. Configured strict Pyright with
  the main checkout's venv: zero errors/warnings. Bandit over `core_engine local`:
  passed. No Docker qualification or release-image rebuild was performed.
- The main checkout's six shared-invariant checks pass: signed engine content,
  scored evidence, v2 review/manifest and coordination guards are unchanged.
- Initial verification performed no commit, push, benchmark run, human-label
  edit, or patch application. The user subsequently authorized a local commit
  of this increment; pushing and merging into the frozen branch remain separate.

Graphify's existing stored graph helped locate reusable contracts. Its launcher
points to an unavailable Python installation, so no graph rebuild was performed;
the implementation decisions above were checked against source and real tests.
