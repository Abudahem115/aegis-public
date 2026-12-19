# Local subprocess operand type evidence (development only)

This package retains source-replayed **type facts**, not security findings.
It does not change M12 process classification, taint, project certification,
the CLI, or the signed engine. In particular, `TEXT` is not `CLEAN` or `SAFE`.
The next consumer must still establish shell/platform context and a specific
violation; it must not remove a coverage gap merely because a type is known.

## Data flow and API

```text
FileSnapshot.content + ProjectModule
         |
         +-- pinned Python parser replay == supplied parser facts
         +-- source-owned CFG / reaching definitions
         |
         v
canonical subprocess call inventory
         |
         v
operand expression -> every reaching definition -> TEXT / UNKNOWN + reasons
         |
         v
immutable ModuleProcessOperandTypes + source/parser identity + result digest
         |
         v
validator rebuilds from source and compares exact runtime types and all fields
```

Python adapter entry points, each in its own same-named file under
`languages/python/`:

- `build_python_process_operand_types(snapshot, module)` builds the facts.
- `validate_python_process_operand_types(result, snapshot, module)` returns
  normally only if complete source replay matches. Rehashing a forged result,
  omitting an UNKNOWN record, or supplying altered parser facts cannot bypass it.

The analysis reads the snapshot in memory and never executes the sample. All
Tree/Node references remain inside the builder's live-tree session; only frozen
dataclasses, tuples, spans, strings and enums leave it. The digest commits to
all fields, but is not a signature or substitute for source replay.

## Deliberately small profile

Schema `aegis.process-operand-types/0.1.0`, profile
`python.local-reaching-text-definitions/0.1.0`:

- Inventories canonical `subprocess.run`, `Popen`, `call`, `check_call`, and
  `check_output`, selecting positional operand zero or explicit `args=`.
- Proves plain string literals, trusted builtin `input()`, parentheses, string
  addition, and simple local assignments only when **all** reaching definitions
  prove text. It retains their IDs and expression spans, in deterministic order.
- Parameters, return values, general calls/conversions, containers, bytes,
  f-strings, unresolved branches, cycles, incomplete dataflow, rebinding and
  ambiguous argument positions remain UNKNOWN. An overwritten parameter may
  prove text from the subsequent assignment; its annotation alone proves nothing.
- Module-level canonical calls have explicit UNKNOWN records. Aliased imports,
  `getattr` dispatch, and `os.system` are outside this inventory. An empty tuple
  therefore says nothing about project safety or complete sink coverage.
- No cross-function parameter-type propagation yet; this does not restrict the
  separate project taint tracker's existing cross-file tracking capability.

Facts are conditional on normal operand evaluation and the explicitly retained
lexical builtin/import identity and unmodified runtime assumptions. They do not
prove reachability, runtime success, neutralization, argument safety, executable
selection, exception behavior, or patch correctness.

## Resource behavior

The module budget is 1,000,000 bytes; selected call inventory is at most 256.
Exceeding either raises `VerifierResourceLimitError`, not silent truncation.
Each proof is bounded by 256 recursive expression steps and depth 32, and each
literal by 65,536 bytes. Proof exhaustion yields UNKNOWN with an explicit reason.
Existing CFG/dataflow and syntax-node budgets also apply. Dependency spans on
UNKNOWN describe the attempted proof, not an exhaustive runtime trace.

## Verification

`tests/unit/test_process_operand_types.py` uses independently authored in-memory
sources: branches, reassignments, shadowing, loops, supported APIs, malformed
positions, resource limits, determinism, native-object exclusion and rehashed
forgeries. A real project-verifier regression checks that constructing TEXT
evidence leaves existing security results and partial-coverage reasons unchanged.
No benchmark samples, human labels or frozen evidence are involved.

## Source-matched invocation-context consumer

`build_python_process_operand_contexts(snapshot, module, context)` now replays
the reviewed subprocess taint/M12 pipeline from the same snapshot and joins it
to the local type inventory by **definition ID + exact call span + target path**.
`validate_python_process_operand_contexts(result, snapshot, module, context)`
rebuilds both sides and the entire join. It never accepts caller-supplied M12
facts based only on their hash.

`ModuleProcessOperandContexts`, schema `aegis.process-operand-contexts/0.1.0`,
retains the full original type inventory, M12 result, explicit target-platform
context, and source-ordered joined records. Each record contains:

- the original type proof and corresponding invocation ID, or explicit missing
  invocation reason for module-level calls;
- `effective_arguments_shape`, backed by the independent type proof for TEXT;
- the original static `shell_mode`, not a claim about an effective interpreter;
- whether UNKNOWN was refined to TEXT, and all original invocation reasons plus
  new proof/join reasons. Module uncertainties remain in the retained M12 result.

An original M12 TEXT would be downgraded to effective UNKNOWN if the independent
source proof could not establish it. On the current branch, the tested
user-defined shadowing `input()` case is already UNKNOWN in both inventories;
the join preserves that refusal. The original result is always retained
unchanged for audit. Literal SEQUENCE classification can stay SEQUENCE; it is
not a proof of element types, argument safety or shell safety.

The explicit POSIX/Windows context is an input, not inferred from the scanner
host. `shell=False` with TEXT is not CLEAN, and `shell=True` plus TEXT is not by
itself a proved injection. Dynamic arguments, executable overrides, identity
uncertainty and all original partiality are not discharged by this join.

This is an internal development API, still not wired to security verdicts or
CLI reporting. Original M12/class-body provenance errors and resource failures
propagate explicitly; they are not converted into an empty successful result.
The consumer reuses the type inventory's limits and the existing taint/M12
budgets. It currently replays CFG/dataflow twice to keep both creation boundaries
source-owned; no performance improvement is claimed.

Dedicated tests: `tests/unit/test_process_operand_contexts.py`. They exercise
live source replay, both platforms, unknown shell mode, unrelated/missing
invocations, shadowing, rehashed tampering and non-execution of fixture code.
