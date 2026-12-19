# Development code-execution evidence bridge

This package turns the neutral project-wide tracking result into exhaustive,
source-bound CWE-94 identity and argument evidence. It remains a development
contract: it does not emit a `Finding`, solver outcome, patch approval, or
project security verdict.

The Python entry point is
`build_python_project_code_execution_evidence(modules, tracking,
requested_policies)`. The exact pinned CWE-94 policy must be present. Before it
accepts upstream tracking, the bridge replays tracking from the supplied
`FileSnapshot` bytes and parsed modules. It never imports or executes scanned
code and never reopens a source path.

For every retained CWE-94 terminal flow the result records:

- the complete original `MultiHopFlow` and directed call chain;
- source and sink snapshot digests;
- the exact sink operand span when positional mapping is proven;
- lexical builtin identity for `input`, `eval`, and `exec`;
- resolved ownership of every cross-function/project hop;
- the original completeness and uncertainty without upgrading it.

The assessment states are intentionally narrower than solver or project
statuses:

- `IDENTITY_BOUND`: source, sink, chain, and dangerous operand zero are proven
  under the recorded lexical model; path feasibility is still unproven.
- `NOT_CODE_ARGUMENT`: builtin endpoint identity is proven, but taint reaches a
  nonzero operand rather than executable code argument zero.
- `UNKNOWN`: positional mapping, builtin identity, or call-chain ownership is
  not proven. The original flow is retained.

The exact acceptance boundary
`validate_python_project_code_execution_evidence` reconstructs the expected
evidence from source-bound inputs. Rehashing an omission, changed digest,
altered operand, changed context, or an uncertainty upgrade cannot make it
valid. The evidence digest is a deterministic consistency identity, not a
signature or proof of authenticity.

Limits remain explicit: lexical identity does not prove immunity to arbitrary
runtime monkey-patching; dynamic dispatch and unresolved calls remain unknown;
the existing tracking, target-count, syntax-node, argument-count, and multi-hop
budgets apply; and an empty assessment set never means `SAFE`.

Dedicated tests in `tests/unit/test_project_code_execution_evidence.py` cover
three-file `input -> relay -> eval/exec`, module and return transport, shadowed
sources/sinks, nonzero operands, keyword/splat uncertainty, deterministic input
order, ownership tampering, upstream forgery, omission, context changes, and
uncertainty upgrades. The next separate layer is bounded path/violation proof;
it must not reuse subprocess evidence or expose findings through the released
project result/CLI until its own replay, solver, and regression gates pass.
