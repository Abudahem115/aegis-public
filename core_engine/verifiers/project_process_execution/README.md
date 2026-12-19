# Project process-execution evidence

This development-only package defines the neutral boundary between the existing
project-wide taint tracker and the Python subprocess context adapter. This
package owns neutral immutable contracts; the language adapter in
`languages/python/build_python_project_process_execution_evidence.py` owns
source replay. Neither runs scanned code, emits a `Finding`, invokes a solver,
approves a patch, or produces a project security verdict.

For one selected, versioned `TaintPolicy`, `ProjectProcessExecutionEvidence`
retains the exact immutable `ProjectTaintTrackingResult`, the canonical target
`ProcessExecutionContext`, and one ordered `ProcessFlowAssessment` for every
terminal `MultiHopFlow`. The complete original M12 `ModuleProcessExecution`
objects for terminal owner modules are also retained, including module-level
uncertainty, limitations, parser provenance and every invocation. Keeping the
full tracking object rather than only its
digest makes a removed or substituted terminal flow visible to validation.

```text
snapshot/module pairs + requested policies + explicit platform context
    |
    +--> replay complete project tracking; compare to supplied tracking
    |
    +--> select terminal_flows (transport hops remain in retained tracking)
    |       |
    |       +--> rebuild original process contexts for terminal owner modules
    |       +--> existing exact module/definition/span process join
    |
    +--> one assessment per terminal flow, including every UNKNOWN
            |
            +--> exhaustive contract + full source-replay acceptance
                 (no security verdict or patch acceptance)
```

Each assessment retains both source and sink module SHA-256 values. When source
replay can correlate the terminal operand to exactly one
`ProcessTaintEvidence` in an exact matching `ProcessInvocationEvaluation`, the
assessment may use `CONTEXT_BOUND` and record the operand span, optional argv
index, and one of `SHELL_COMMAND`, `EXECUTABLE_SELECTION`, or `ARGUMENT`. If the
join, operand, or role is not unique, the original flow still appears with
`UNKNOWN`, an unknown control kind, no guessed operand/index, and an explicit
reason.

The implemented adapter requires the exact current
`python_interprocedural_cwe78_shell_rule().taint_policy` among the requested
policies. It covers retained tracking flows to the five subprocess APIs in
that policy, not all process APIs or arbitrary custom policies.

Crucially, M12's callee-local taint evidence is **not** a seeded caller flow.
Across files the adapter records
`cross_file_process_role_requires_seeded_source_replay` and leaves the role
UNKNOWN, even when the shell option is known. Equal byte offsets in two files
are not source identity. Only same-module unique existing role evidence,
trusted source/sink identity, resolved chain ownership, and an unambiguous
source operand may yield CONTEXT_BOUND. This contract does not itself prove
interprocedural operand type, path feasibility or shell injection.

`CONTEXT_BOUND` is not `SAFE`. In particular:

- `TEXT` is an operand-shape fact, not neutralization;
- `ARGUMENT` only means shell-separated argument placement and leaves target
  program semantics unmodeled;
- `EXECUTABLE_SELECTION` may itself be dangerous;
- an empty assessment inventory does not prove project coverage or safety;
- upstream partiality and resource bounds are never upgraded here.

Result `completeness` is the monotonic merge of tracking, retained process
modules, flow and invocation completeness, and UNKNOWN assessments. It stays
PARTIAL for an empty assessment inventory with partial upstream evidence.
COMPLETE only describes this bounded evidence construction, not full coverage.

Both assessment and project identities hash every retained field in canonical
JSON. Those digests detect accidental mutation; they are not signatures or
proof of historical authenticity. The contract validator additionally checks
exact runtime types, canonical ordering, resource bounds, unique role evidence,
source/sink digest provenance, and exhaustive one-to-one terminal-flow
retention. Use `validate_python_project_process_execution_evidence` for source
acceptance: it independently rebuilds the complete result and exact-compares
values and recursive runtime shapes. Recomputing digests does not authorize
deleting flows, original module limitations, or changing roles or contexts.
The structural validator alone cannot authenticate caller-supplied history.

All parsing uses `FileSnapshot.content` and the pinned Python grammar/ABI.
No source path is reopened and no Tree/Node escapes the language session.
Syntax and project analysis retain their existing bounds; the assessment cap
is imported from the existing multi-hop evidence cap, not duplicated.

Tests: `tests/unit/test_project_process_execution.py` exercises genuine
synthetic three-file source replay, exact terminal selection, POSIX/Windows,
shell-disabled context, shadowed names, determinism, resource failures and
honestly rehashed tampering. The companion `test_project_process_execution_contracts.py`
uses deliberately constructed shape fixtures, including CONTEXT_BOUND; those
fixtures are not claimed as source-derived cross-file role proofs.

Next: a separately reviewed seeded operand/type/context derivation, conditional
path/violation integration, versioned presentation, and patch acceptance tests.
This increment does not expand released or scored benchmark coverage.
