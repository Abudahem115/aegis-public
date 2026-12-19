# AEGis Verifier Layer

`core_engine/verifiers` is the language-general boundary that turns
validated parser/linker facts into bounded control-flow, data-flow, taint, and
constraint evaluations. The implemented verifier layer is closed through
Milestone 21 family-accounting closure and the VER-83 soundness correction. The detailed historical
sections below preserve the staged M1-M13.2 design record; the maintained
normative scope is `docs/security_assurance_baseline.md`, and the executable
extension boundary is `rule_sdk/README.md`. Its current
milestone contains CFG schema `0.4.0`, Data Flow schema `0.1.0`, Taint schema
`0.2.0`, pre-solver Taint Rule schema `0.2.0`, Taint Rule result schema `0.1.0`,
and candidate-path constraint schema `0.1.0`. It now also contains command
execution-context schema `0.1.0` and neutralization evaluation schema `0.2.0`,
plus candidate-violation
constraint schema `0.1.0`, candidate-violation witness schema `0.1.0`, and
candidate-local Finding schemas `0.1.0`, plus VerificationResult schema
`aegis.verification-result.v2`: immutable result contracts and deliberately
bounded, function-only Python vertical slices. Process-execution schema
`0.1.0` and neutral interprocedural schema `0.1.0` additionally classify
subprocess execution roles and map exact resolved call arguments to function
parameters, respectively. Interprocedural Taint schema `0.1.0` now adds a
separate, explicitly selected, one-call-boundary security bridge from existing
caller Taint evidence to reusable callee Data Flow.

The Taint slice records policy-driven possible source-to-sink local value
flows. The first bounded Z3 slice evaluates only candidate-path feasibility.
The separate first neutralization slice evaluates one narrow `os.system` /
`shlex.quote` shape against an explicit target-shell context. The first
candidate-violation slice composes that result with the already versioned path
formula in a new, separately identified solver constraint. These slices do
**not** prove exploitability or produce a project-wide security verdict. An
eligible, complete composed `SAT` can now be mapped to one witnessed
candidate-local `Finding`. A separate aggregation boundary can collect an
explicitly provided rule set, local evaluations, and eligible Findings without
aggregating solver truth values. As of Milestone 18 (not covered elsewhere in
this M13.2-era document), `aegis scan` does run project verification through
`PythonProjectVerifier` under a CLI-owned policy binding three closed reviewed
profiles, and surfaces a bounded `SecurityVerdict` -- see
`docs/security_assurance_baseline.md` for the current, accurate description.
Precise Finding production remains bounded to those three reviewed profiles;
Milestone 21 separately accounts for the wider declared CWE-78/CWE-94 family
surface as explicit evidence or uncertainty. These APIs do not modify source
code. A Finding still means only that one narrow rule formula is satisfiable
inside its declared modeled scope.

Milestone 19 adds a versioned `RuleManifest`, immutable exact-version
`RuleRegistry`, experimental/reviewed release gate, semantic rule digests, and
registry-to-project-config materialization. The existing CLI rules now enter
the verifier through this SDK. M19 adds no new production CWE and does not
turn an analysis-profile label into executable semantics. Milestone 20 promoted
the exact CWE-94 eval/exec profile and pinned the first three product profiles.
Milestone 21 adds Python family-coverage schema `0.1.0`,
ProjectVerificationResult schema `0.2.0`, and CLI report `v4`.

## Milestone 21 — fail-closed CWE-family accounting

The Python 3.12 profile
`aegis.python.3.12.top10-ai-families.family-coverage@2.0.0` is a versioned
catalog and conservative boundary, not a claim that static analysis solves
every Python runtime behavior. For every configured CWE-22/78/89/94 project
module it records one immutable `PythonFamilyCoverageResult`, bound to the
module source SHA-256 and included in the project result digest.

The identity moved twice. `...cwe-78-cwe-94.family-coverage@1.0.0` is the
version the frozen RQ5 records name, and `@1.1.0` added CWE-89 under a name
that still listed two families. CWE-22 made that name wrong rather than
incomplete, so the id changed with it -- which is what an identity change is
for.

An encountered family-relevant shape has only three acceptable outcomes:

- exact candidate evaluation with `SAT` or `UNSAT` evidence;
- an ordinary no-candidate result where no family surface or uncertain
  boundary is present; or
- a named family gap that makes project completeness `PARTIAL` and the
  zero-Finding CLI verdict `inconclusive`.

The gate canonicalizes ordinary import aliases for accounting and explicitly
names module/class/deferred scope, star imports, dynamic or unresolved calls,
runtime namespace mutation, absent third-party code, native boundaries, and
unreviewed calls in sensitive standard-library namespaces. It never converts
those shapes to `UNSAT` or `no_findings_detected`.

Precise rules currently cover function-local `os.system`, built-in
`eval`/`exec`, and cross-function shell-enabled `subprocess.Popen`, `call`,
`check_call`, `check_output`, and `run`. The interprocedural rule/profile is
version `2.0.0`; the CLI product policy is version `2.0.0`. Other cataloged
Python 3.12 standard-library execution surfaces remain conservative boundaries
until a separately reviewed rule can produce real solver evidence.

Family closure therefore means **accounting closure**: no reviewed or
conservatively sensitive boundary can disappear as silent success. It does
not mean zero false negatives, zero false positives, exploitability proof,
whole-runtime reflection resolution, analysis of absent dependency bodies, or
coverage of future Python versions under the same profile identity.

## Milestone 13.1 — neutral argument-to-parameter mapping

The first interprocedural slice is deliberately security-neutral. It consumes
explicit `InterproceduralModuleInput` pairs—each containing the exact
`FileSnapshot` and its provenance-matching `ProjectModule`—plus the complete
`CallGraph`. The general `build_project_interprocedural_flow()` boundary
selects an explicit language plugin and returns immutable
`CallArgumentBinding` evidence:

```text
caller argument expression
        |
        v
resolved runtime CallGraph edge
        |
        v
exact callee parameter
```

This record contains no taint state, subprocess role, CWE identity, Finding,
solver result, or security verdict. Those interpretations belong to later
adapters. M13.1 does not yet seed callee Data Flow, propagate returns, compute
function summaries, or iterate recursive cycles.

The Python `0.1.0` profile supports plain resolved function calls with:

- explicit positional and keyword arguments;
- positional-only, positional-or-keyword, and keyword-only parameters; and
- omitted scalar-literal defaults without inventing a caller argument.

An omitted dynamic default is call-scoped `PARTIAL` because Python evaluates
the expression once when the function definition executes, not at each call.
Expanded `*args`/`**kwargs`, variadic parameters, decorated callees, class
construction, and signature mismatches emit no guessed binding and retain an
explicit call-scoped reason. Unresolved calls are not guessed and do not make
an otherwise unrelated neutral mapping partial; a later security adapter must
decide whether an unresolved boundary is relevant to its tracked flow.

Every selected binding carries separate caller and callee SHA-256 provenance,
exact byte spans, deterministic call-site/edge/value/parameter/binding IDs,
and the canonical whole-graph digest. Before mapping, the Python plugin reruns
the closed deterministic linker over the exact supplied modules and requires
the supplied graph to equal that canonical result. This rejects a forged edge
even when it points to another real definition. Tree-sitter is used only
inside the Python verifier session; only copied AEGis values cross the public
boundary.

The binding behavior follows the Python 3.12 language reference for
[`Calls`](https://docs.python.org/3.12/reference/expressions.html#calls) and
[`Function definitions`](https://docs.python.org/3.12/reference/compound_stmts.html#function-definitions).

## Milestone 13.2 — explicit one-hop Taint security bridge

M13.2 does not add security meaning to M13.1. It introduces the separate
`interprocedural_taint` package and the language-general
`analyze_project_interprocedural_taint()` boundary. The caller supplies exact
M13.1 snapshot/module pairs and result, the same canonical `CallGraph`,
provenance-matching precomputed `ModuleCFG`, `ModuleDataFlow`, and
`ModuleTaint`, the exact producing `TaintPolicy`, and a sorted unique tuple of
M13.1 `binding_id` values to evaluate.

The bridge never assumes that a selected argument is tainted. Its call target
must be a sink in the supplied policy, and a seed is created only when an
existing complete caller `TaintFlow` reaches that exact call span and raw
argument index. The seed binds that caller flow to the exact M13.1 callee
parameter and its existing `PARAMETER` definition. A clean selected argument
therefore creates no seed and remains complete within this narrow scope.

```text
existing caller TaintFlow
        |
        v
selected exact M13.1 CallArgumentBinding
        |
        v
callee PARAMETER definition seed
        |
        v   reuse CFG + reaching definitions
fresh bounded seeded Taint transfer
        |
        v
configured runtime sink in the callee
```

The bridge does **not** rebuild or mutate CFG, Data Flow, or local Taint. Data
Flow is source-independent and is reused as-is. Only the taint transfer is
rerun with a new parameter seed because ordinary intra-procedural analysis
correctly begins a parameter without caller taint. Python reparses only the
same immutable `FileSnapshot.content`, through the pinned grammar/ABI path, to
copy raw argument-value and assignment/sink spans. No native Tree-sitter
object enters a public result.

`ProjectInterproceduralTaint` schema `0.1.0` contains canonical selected
bindings, caller-to-parameter seeds, callee-parameter-to-sink flows, exact
policy/CallGraph/M13.1 provenance, limitations, and binding/seed-scoped
uncertainty. A module-level caller, partial caller Taint, partial callee Data
Flow, or partial callee Taint is never treated as complete flow evidence.

This slice is deliberately one hop. It does not propagate callee returns,
iterate recursion or cycles, classify subprocess execution context, select a
CWE, create a `RuleCandidate`/`Finding`, invoke a solver, or produce a security
verdict. `RuleCandidate` remains unchanged; no optional `call_chain` field was
added before a later rule/candidate schema can define and validate its exact
meaning.

## Dependency and execution boundaries

Runtime data flows toward presentation:

```text
Project
   |
   v
Validation -> Parsers + Linking -> Verifiers -> Result -> Local CLI
```

Code dependencies point from applications to engine APIs:

```text
local/cli  ---------------------->  core_engine public APIs
server     ---------------------->  core_engine public APIs (future)

core_engine  -X->  local
core_engine  -X->  terminal presentation
```

The general `build_module_cfg()` orchestrator receives an explicit
`CFGBuilderPlugin`; it contains no Python branch. Python is the first plugin,
not a language assumption embedded in the common CFG contracts.

## Current input contract

The Python CFG slice receives both:

- the exact immutable `FileSnapshot` produced by validation; and
- its provenance-matching `ProjectModule` produced by parsers.

Before native parsing, the boundary revalidates the snapshot digest, byte
length, source path, language identity, parser IR, and parser provenance. CFG
construction reads only `FileSnapshot.content`. It does not reopen the path,
execute project code, mutate parser IR, or modify the closed parser contract.

The Python implementation calls the existing pinned parser grammar loader and
ABI check, then parses the same captured bytes. This reuse is intentionally
bounded: parsers remain responsible for IR, scopes, symbols, calls, and
linking; verifiers own CFG and later data-flow/taint semantics.

## Native Tree-sitter lifetime policy

`Tree`, `Node`, `TreeCursor`, and query captures containing native nodes may
exist only inside a live Python verifier build/analysis session. They may be
passed between private in-session builder functions while the owning tree
remains alive, but they must never be placed in a public contract, cached,
serialized, or returned from a CFG, Data Flow, or Taint public API.

Only copied AEGis values cross the session boundary:

```text
FileSnapshot.content
        |
        v
live Tree-sitter Tree + Nodes
        |
        v  copy identity, kind, and SourceSpan
immutable ModuleCFG / ModuleDataFlow / ModuleTaint
        |
        `-- contains no native syntax object
```

This is an ownership rule. It does not make undocumented claims about a
particular crash or garbage-collection behavior.

## CFG schema 0.4.0

The current public values are:

- `ModuleCFG`: module, source, parser, grammar, ABI, schema, and coverage
  provenance;
- `FunctionCFG`: one named function with explicit entry, exit, completeness,
  nodes, edges, and unsupported syntax;
- `CFGNode`: deterministic identity, kind, module/definition ownership,
  source SHA-256, and byte-oriented `SourceSpan`;
- `CFGEdge`: source ID, target ID, and explicit transfer kind;
- `UnsupportedControlFlow`: syntax kind, span, and reason.

Module scope coverage is explicitly `FUNCTIONS_ONLY`. Module-level executable
statements are not yet represented and must not be inferred as covered.

### Implemented Python shapes

The first vertical slice models:

- function `ENTRY` and `EXIT`;
- sequential statements;
- statements containing calls;
- `if` with an optional `else`;
- source-ordered chains containing any number of `elif` clauses and an optional
  final `else`;
- short-circuit `and` and `or`, including nested parenthesized expressions;
- `not` by reversing the underlying expression's true and false transfers;
- explicit true and false condition transfers;
- `while`, including short-circuit conditions and optional `else`;
- `for` with distinct one-time iterable initialization and repeated
  next-item/target-binding nodes;
- normal loop completion through optional `else` and `break` bypass around it;
- `continue` back to the full `while` condition entry or the `for` next-item
  node;
- nested `break` and `continue` owned by the innermost active loop;
- `return` transfers to function exit;
- unreachable statements after a return without inventing fallthrough from the
  return node;
- `raise` transfers to function exit (Milestone 16), structurally identical
  to `return`, via a real terminating `CFGNodeKind.RAISE` node and one
  outgoing `CFGEdgeKind.RAISE` edge -- no longer the misleading `UNSUPPORTED`
  node with `NORMAL` fallthrough this document's "deferred" list below still
  describes for `raise`;
- nested named functions as independently owned function CFGs.

The CFG slice is structural only. A `CALL` node by itself does not imply data
flow, taint, reachability across functions, argument/parameter mapping, or a
security finding. Later layers must prove their own relationships against the
CFG and parser provenance.

For `and`, the right operand is reachable only from the left operand's true
transfer. For `or`, it is reachable only from the left operand's false
transfer. Each atomic condition has exactly one true and one false outgoing
edge. The CFG does not claim that skipped operands were evaluated.

A `for` loop uses `ITERATOR_INIT` once for evaluation of the iterable and
`ITERATOR_NEXT` for each next-item request plus target binding. The latter has
exactly one `ITERATE` and one `EXHAUSTED` transfer. This separation prevents a
back edge from falsely re-evaluating an iterable expression. A `while` back
edge and its `continue` transfer target the entry of the complete modeled
condition, not an arbitrary atomic operand.

Loop `else` suites are entered only by a false `while` condition or exhausted
`for` iterator. A `BREAK` transfer bypasses that suite. Exception exits and
iterator failures are not modeled yet, so functions containing the deferred
exception-related shapes below remain explicitly `PARTIAL`.

## Data Flow schema 0.1.0

The first Data Flow slice is a language-general immutable contract with a
Python implementation. Its declared scope is `FUNCTION_LOCALS_ONLY`; it does
not imply module, global, closure, object-field, heap, or inter-procedural
coverage.

For each function it emits:

- `VariableDefinition` facts for parameters, assignments, augmented
  assignments, synchronous `for` targets, and function-local imports;
- an explicit `UNBOUND` entry definition for every non-parameter local, so a
  possibly uninitialized path cannot disappear from the result;
- `VariableUse` facts attached to the CFG node where the read occurs;
- `ReachingDefinition` relations from each entry-reachable use to every
  same-name definition that may reach it; and
- `UnsupportedDataFlow` facts that force `DataFlowCompleteness.PARTIAL`.

The solver is a forward, may-reaching-definitions fixed point. A runtime
definition kills prior definitions of the same normalized local name and then
generates its own fact. Reads on an assignment or augmented-assignment node use
the incoming state, so `x = x + 1` and `x += 1` read the preceding value before
the new definition becomes visible. Facts in CFG nodes unreachable from
function `ENTRY` receive no fabricated reaching relation.

`for` requires one edge-sensitive rule. Its `ITERATE` transfer generates the
iteration-target definition, while `EXHAUSTED` preserves the incoming state.
Consequently, code following a possibly zero-iteration loop can receive both
`UNBOUND` and the iteration definition; the loop body receives only the
iteration definition.

Python identifiers are normalized through the same parser text policy.
Unpacking targets are definitions, not reads. Attribute and subscript writes
do not define local variables, but their receiver and index expressions remain
reads. A local annotation without a value creates no runtime definition.
Parser-proven `global` and `nonlocal` names are outside the declared local-only
scope.

The following currently force explicit partial Data Flow:

- any partial CFG syntax, including exception, context-manager, async,
  generator, and other gaps listed below;
- walrus definitions and `del` unbinding;
- list, set, dictionary, and generator comprehension scopes;
- local PEP 695 type-alias binding and lazy evaluation;
- lambda and nested function/class binding semantics;
- dynamic namespace operations such as relevant `exec`, `eval`, `globals`,
  `locals`, and `vars` facts; and
- repeated same-name definitions represented inside one coarse CFG node.

`COMPLETE` means complete only for the declared function-local facts over the
modeled normal CFG. It does not mean exception-complete Python execution or a
security verdict. Full SSA, phi nodes, alias/points-to analysis, object fields,
heap state, and call/return transfer are not part of Data Flow schema `0.1.0`.

## Taint schema 0.2.0

The first Taint slice is language-general at its public boundary and Python is
its first plugin. `analyze_module_taint()` accepts the exact `FileSnapshot`,
`ProjectModule`, `ModuleCFG`, `ModuleDataFlow`, selected `LanguageId`, explicit
`TaintPolicy`, and `TaintAnalyzerPlugin`. It rejects any source, parser,
grammar, ABI, CFG, Data Flow, language, policy, or plugin mismatch before
accepting the result.

`TaintPolicy` is caller-supplied and versioned. It contains bounded, explicitly
sorted tuples of exact static source and sink call paths, for example
`(("input",),)` and `(("os", "system"),)`. Taint schema `0.2.0` does not ship a CWE
rule, infer aliases, discover policies, or treat a target-name match as a
finding. Surface spelling is intentional: `alias()` does not match a policy
for `input()` merely because it may reference the same runtime object.

The declared coverage is
`FUNCTION_LOCAL_VALUES_STATIC_CALL_PATHS`. Within a function whose upstream
Data Flow is complete, the Python plugin currently models:

- a configured source call assigned to one or more local targets;
- propagation through local assignments and augmented assignments using
  reaching-definition evidence;
- branch merges as may-flow, preserving a possible tainted definition without
  inventing a flow from a clean alternative;
- kill semantics when a later clean assignment is the only definition reaching
  the sink;
- configured source calls nested directly inside a configured sink argument;
- tainted local values appearing anywhere inside a sink argument expression;
  and
- one deterministic shortest definition chain as evidence for each unique
  source-call/sink-argument pair.

The propagation is deliberately conservative: absent sanitizer semantics, an
unknown expression or function transforming a tainted local value is assumed
to preserve possible taint. This can over-approximate flows. Sanitizers,
implicit flows, object fields, heap mutation, alias/points-to semantics,
module/global/closure state, import-alias target resolution, argument-to-
parameter transfer, return transfer, and inter-procedural propagation are not
part of `ModuleTaint`. M13.2 provides only the separate selected one-hop bridge
described above.

`for` iterator-to-element transfer is not yet modeled, so any iteration-target
definition emits `iteration_element_flow` and makes that function's Taint
result `PARTIAL`. More importantly, a `PARTIAL` Data Flow function produces no
taint flows at all and emits `upstream_data_flow_partial`; incomplete reaching
definitions are never treated as complete evidence. A `COMPLETE` result means
complete only inside the declared local/static-call abstraction. Zero flows is
not a statement that the function is secure.

Every `TaintFlow` records the configured source and sink target paths, exact
parser-owned call spans, zero-based sink argument index, and local definition
chain. Module validation proves both endpoints exist as runtime calls in the
same parser-IR function. Results are immutable data; they are not
`VerificationResult`, `RuleEvaluation`, `ConstraintEvaluation`, or `Finding`.

Schema `0.2.0` additionally stores `policy_sha256`: SHA-256 over canonical
UTF-8 JSON containing the complete policy schema, identity, version, sources,
and sinks. Later rule stages therefore reject a policy whose content changed
while its ID and version were reused.

## Pre-solver Taint Rule schema 0.1.0

`evaluate_taint_rule()` is a language-general rule application boundary. A
`TaintRuleDefinition` binds a stable rule ID/version, CWE identifier, language,
title, exact `TaintPolicy`, and selected argument positions for every policy
sink. The evaluator contains no Python branch. Language-owned modules supply
reviewed rule definitions using the same contracts.

The first reviewed definition is
`AEGIS.PYTHON.CWE-78.OS-SYSTEM@1.0.0`. Its intentionally narrow policy and sink
selection are:

```text
source static path: input
sink static path:   os.system
sink argument:      0
```

The rule converts each eligible `TaintFlow` into a `RuleCandidate`. A candidate
copies the source/sink paths and spans, sink argument index, function identity,
Taint flow identity, and local definition chain. It has no `solver_result` and
is not a `Finding`. This distinction is mandatory: classification of a
possible path does not establish that a violation formula is `SAT`, that
neutralization is absent, or that exploitation is possible.

Every upstream Taint uncertainty becomes a structured `RuleUncertainty`.
Consequently, a rule result is `PARTIAL` whenever any analyzed function is
partial, even if candidates were found. A complete result with zero candidates
means only that this exact rule found no candidate in its declared abstraction;
it is not a security verdict.

The first rule matches parser-normalized static surface paths, not Python
runtime object identity. Aliases, shadowed `input`, reassigned `os`, dynamic
attributes, import resolution, sanitizers, shell semantics, platform command
parsing, and exploitability are not resolved by this rule version. These gaps
can cause conservative over-approximation or missed aliases and must not be
hidden in presentation.

### Explicitly deferred Python shapes

The builder currently emits `UNSUPPORTED`, records the exact source span, and
marks the affected `FunctionCFG` as `PARTIAL` for:

- `async for`;
- `try` and its handlers/finally behavior;
- `with`;
- `match`;
- `await`, `yield`, generators, and lambdas.

`raise` is no longer in this list -- Milestone 16 gave it real `RAISE`
termination (see the CFG shapes above). Which exception clause, if any,
would catch a given `raise`, and any control flow inside a `try`/`except`/
`with`/`match` body, remains unmodeled by the CFG layer.

Later milestones replace these records with reviewed semantics one construct at
a time. Unsupported syntax must never be silently interpreted as complete.

## Determinism contract

Determinism is a required trust property, not a presentation preference:

- every public collection is an immutable tuple;
- every tuple with set-like semantics is explicitly sorted by a dedicated key;
- graph IDs never use Python's process-randomized `hash()`;
- node IDs use parser definition identity, a deterministic construction
  ordinal, node kind, and byte span;
- validators reject duplicate IDs, duplicate edges, unsorted tuples, dangling
  endpoints, invalid branch/loop/return edge kinds, malformed iterator
  initialization/exhaustion, and provenance mismatches;
- construction never depends on dictionary or set iteration order;
- the same validated snapshot and contract versions must produce equal CFG
  values.

Internal dictionaries may be used for identity lookup only. Their iteration
order must not determine a public result.

## Verification result semantics

Whole-run execution state and solver truth values are separate contracts:

```text
VerificationResult.execution_status
    COMPLETE | PARTIAL | ERROR | NOT_RUN

RuleEvaluation.execution_status
    COMPLETE | PARTIAL | ERROR | NOT_RUN

ConstraintEvaluation.solver_result
    SAT | UNSAT | UNKNOWN

Finding.assessment.verification_basis
    BOUNDED_FORMAL_VERIFICATION

Finding.assessment.completeness
    COMPLETE_FOR_MODELED_SCOPE
```

`SAT`, `UNSAT`, and `UNKNOWN` are never project statuses. `NOT_RUN` is not a
solver result. A project may eventually contain many rules and constraints with
different local outcomes. The CLI must summarize those outcomes without
collapsing them into `PROJECT SAFE`, project-wide `UNSAT`, or an equivalent
claim. `Finding` deliberately has no `solver_result`, confidence, severity, or
security-verdict field: it references one exact SAT evaluation through its
assessment identity and retains its limits and evidence separately.

`UNKNOWN` does not automatically make `execution_status` partial. If a rule
ran to completion and its bounded solver returned `UNKNOWN`, rule and result
execution remain `COMPLETE` while the exact solver reason is retained in
`uncertainty_reasons`. `PARTIAL`, `ERROR`, and `NOT_RUN` describe execution
coverage only.

Candidate-path schema `0.1.0` invokes pinned `z3-solver==5.0.0.0` only for one
validated Boolean path formula at a time. Native solver values remain inside
the backend and never enter public contracts. Z3 documents per-solver
`timeout` in milliseconds and `rlimit` as a solver resource bound in its
[parameter reference](https://microsoft.github.io/z3guide/programming/Parameters/).

## Candidate-path constraint schema 0.1.0

`build_candidate_path_constraint()` is the language-general boundary between
one validated `RuleCandidate` and a solver-independent immutable constraint.
The Python plugin reparses only `FileSnapshot.content`, maps atomic CFG
condition spans inside that session, copies the supported semantics, and lets
no Tree-sitter object escape.

The first encoding profile is `aegis.boolean-path-feasibility.v1`. It asks one
question only: does at least one completely encoded, bounded, acyclic CFG path
from function entry to the candidate sink satisfy its Boolean transfer
requirements? It supports Boolean literals, local truth tests, and `==`/`!=`
against primitive literals. Dynamic evaluations are not correlated across
different CFG nodes because Python truth/equality operations may be stateful;
this conservative choice avoids an unsound `UNSAT`. Unsupported expressions,
ambiguous reaching definitions, relevant cycles, partial upstream facts, path
explosion, and encoding-budget exhaustion discard the partial formula and
produce `UNKNOWN` with an explicit reason.

`solve_candidate_path_constraint()` revalidates CFG, Data Flow, rule ownership,
formula provenance, solver identity, and solver limits before and after the
backend call. Z3 receives a per-constraint 1,000 ms timeout and 100,000 resource
limit by default; both are bounded contract values. The canonical formula
digest is computed from the language-neutral IR, never Z3 pretty-printing.

The interpretation is deliberately narrow:

- `SAT`: at least one encoded candidate path is feasible in this abstraction;
- `UNSAT`: every encoded candidate path contradicts the supported Boolean
  semantics;
- `UNKNOWN`: the formula was not completely encoded or Z3 did not decide it.

Every path constraint records `dynamic_condition_re_evaluation_not_correlated`,
`neutralization_not_modeled`, and `path_feasibility_only`. Therefore neither
its `SAT` nor its `UNSAT` is a CWE-78 verdict, and this constraint emits no
`Finding`. `neutralization_not_modeled` remains correct for path schema
`0.1.0`; composition occurs only in the distinct candidate-violation schema
below and does not change the path formula's meaning.

## Neutralization evaluation schema 0.1.0

`analyze_candidate_neutralization()` is a language-general boundary with an
explicit `NeutralizationAnalyzerPlugin`. It validates the immutable snapshot,
module, CFG, Data Flow, Taint, Rule, candidate, language, and execution context
before accepting plugin output. Python is the first implementation; the
common orchestrator contains no Python branch.

The caller must select a canonical `CommandExecutionContext`. The current
shell profiles are `POSIX_SH` and `WINDOWS_CMD`. The analyzer never infers the
deployment shell from the scanner host: scanning on Windows does not imply a
Windows target, and scanning on Linux does not imply a POSIX target. Context
identity, version, selected profile, and canonical SHA-256 are preserved in
every evaluation.

The first profile is
`aegis.python.cwe-78.os-system.neutralization@1.0.0`. It applies only to
`AEGIS.PYTHON.CWE-78.OS-SYSTEM@1.0.0`, sink `os.system`, and argument zero. It
reparses only `FileSnapshot.content` and copies all evidence before the live
Tree-sitter session ends. Its expression subset is intentionally small:

- string literals, parentheses, and string `+` composition;
- the configured tracked source call, directly or through uniquely reaching
  local assignment definitions;
- an exact static `shlex.quote(...)` target with a visible canonical
  `import shlex`, no conflicting/wildcard import, no relevant dynamic namespace
  hazard, and no lexical `shlex` rebinding; and
- exactly one quoted tracked fragment after the reviewed `/bin/ls -l ` command
  template, with no unsupported shell syntax in a static suffix.

The local outcomes are not solver or project statuses:

- `EFFECTIVE_FOR_CONTEXT`: every tracked tainted fragment is enclosed by the
  reviewed `shlex.quote` mechanism, the exact reviewed `/bin/ls -l ` template
  establishes the command boundary, and the selected profile is `POSIX_SH`;
- `NOT_PRESENT`: the completely analyzed command expression contains tracked
  raw taint and no recognized neutralization mechanism;
- `INEFFECTIVE_FOR_CONTEXT`: a recognized mechanism exists but another tracked
  tainted fragment remains raw; and
- `UNKNOWN`: platform guarantees, target identity, command-selection policy,
  prefix grammar, upstream completeness, syntax, reaching definitions, or
  resource bounds are insufficient.

`shlex.quote(input())` used as the complete command is `UNKNOWN`, not an
automatic success: the intended command-selection policy is not established.
Any recognized `shlex.quote` under `WINDOWS_CMD` is also `UNKNOWN`, because
Python documents that its correctness is not guaranteed for non-POSIX shells.
Complex static shell prefixes, f-strings, aliases such as
`import shlex as alias`, and unsupported transforms remain `UNKNOWN` in this
first profile rather than receiving guessed semantics. Other fixed commands,
including apparently simple commands, are also `UNKNOWN` until a separately
reviewed command-semantics profile exists; fixed spelling alone does not prove
that a command will not reinterpret its argument.

`EFFECTIVE_FOR_CONTEXT` means only that shell special elements in the tracked
value are neutralized inside this declared POSIX/static-target abstraction. It
does not prove absence of argument injection, runtime monkey-patching,
environmental command substitution, a different CWE, exploitability, or
project safety. Every result records those limitations and contains neither a
`Finding` nor a security verdict. The separate subprocess profile below does
not broaden this `os.system` neutralization profile. Allowlists, generic
sanitizer discovery, and general Windows quoting remain outside its scope.

## Process-execution separation schema 0.1.0

`analyze_module_process_execution()` is a language-general boundary with an
explicit `ProcessExecutionAnalyzerPlugin`. It accepts provenance-matching
snapshot, parser module, CFG, Data Flow, Taint, exact policy, and a canonical
caller-selected `ProcessExecutionContext`. The common boundary contains no
Python branch. Python is the first implementation and reparses only
`FileSnapshot.content`; every public result is immutable and contains no
Tree-sitter `Tree` or `Node`.

The caller selects `POSIX` or `WINDOWS` independently of the scanner host.
Context identity, version, platform profile, and canonical SHA-256 are copied
into `ModuleProcessExecution`. The first Python policy is
`aegis.python.subprocess.input@1.0.0` and selects only canonical static calls
to:

- `subprocess.run`;
- `subprocess.Popen`;
- `subprocess.call`;
- `subprocess.check_call`; and
- `subprocess.check_output`.

The analyzer requires a visible canonical `import subprocess` and rejects
visible rebinding, conflicting/wildcard imports, and dynamic-namespace
hazards. Exact-path calls whose `subprocess` identity is not established are
retained as `UNKNOWN`. Noncanonical aliases such as
`import subprocess as sp` are outside this first exact-surface policy and are
declared by the result limitation
`canonical_subprocess_module_identity_only`; they are not silently claimed as
analyzed.

Tracked input is assigned one or more distinct control roles:

| Effective invocation | Tracked operand | Role |
|---|---|---|
| `shell=True` with supported text `args` | command text | `SHELL_COMMAND` |
| `shell=False`, sequence, no `executable=` | `args[0]` | `EXECUTABLE_SELECTION` |
| `shell=False`, fixed executable sequence | `args[1:]` | `ARGUMENT` |
| `shell=False`, explicit `sh -c`, `cmd /c`, or supported PowerShell command flag | interpreter command operand | `SHELL_COMMAND` |
| `shell=False`, or POSIX `shell=True`, with tracked `executable=` | effective executable/shell | `EXECUTABLE_SELECTION` |
| dynamic/ambiguous platform, shell, container, or operand position | unresolved operand | `UNKNOWN` |

`shell=False` means only that Python does not insert its platform shell. It
does not prevent the caller from explicitly executing `sh -c`, `cmd /c`, or
PowerShell `-Command`; those reviewed literal shapes are therefore shell
command control. Under `shell=False`, `executable=` is evaluated before
`args[0]` as the actual program selector. When it overrides the program,
tracked `args[0]` is classified as an argument/`argv[0]`, not program
selection. POSIX `shell=True` separately treats it as a replacement shell;
the Windows shell-true form remains unresolved.

Executable resolution is recorded separately as implicit shell, absolute
literal, relative literal, PATH-search literal, tainted, or unknown. A PATH
lookup is never relabeled as a fixed trusted path. `cwd`/`env` and the target
program can still affect runtime behavior; the classifier proves no runtime
identity or harmlessness.

`ARGUMENT` is intentionally not named `CLEAN` or `SAFE`. It establishes only
that the tracked value occupies a separate modeled argument under
`shell=False`. Target-specific option/argument interpretation remains
unmodeled and is recorded as
`target_program_semantics_not_modeled`. Windows `.bat`/`.cmd` dispatch with
tracked arguments is `UNKNOWN` because Python documents that the operating
system may launch batch files through a shell even when Python did not request
one. A single text `args` value with `shell=False` remains `UNKNOWN` for the
Windows profile. Windows `shell=True` plus `executable=` is also `UNKNOWN`
because the documented replacement-shell guarantee is POSIX-specific.

The module result is `PARTIAL` whenever an invocation or upstream taint fact
is unresolved. It preserves every upstream flow exactly once with source,
definition-chain, call-argument, optional `argv` index, and role evidence.
Canonical IDs cover the complete invocation and module content. Hard limits
bound syntax nodes, invocations, evidence, reason codes, and uncertainty.

This schema classifies execution context only. It creates no CWE rule,
candidate-violation formula, solver result, `Finding`, severity,
exploitability claim, remediation authorization, or project security verdict.

## Candidate-violation constraint schema 0.1.0

`build_candidate_violation_constraint()` is a language-neutral composition
boundary. It accepts one validated candidate-path constraint and evaluation,
one validated neutralization evaluation for the same candidate/context, and
their exact upstream provenance. It does not reparse source, discover a
sanitizer, or contain a Python branch.

The encoding profile is `aegis.candidate-path-neutralization.v1`. Its exact
formula is:

```text
candidate_violation := candidate_path_formula AND violation_predicate
```

The neutralization outcome determines the second operand only when both
upstream results are decided:

| Path evaluation | Neutralization outcome | Composition behavior |
|---|---|---|
| `SAT` or `UNSAT` | `NOT_PRESENT` or `INEFFECTIVE_FOR_CONTEXT` | `violation_predicate = true`; Z3 evaluates the complete composed formula. |
| `SAT` or `UNSAT` | `EFFECTIVE_FOR_CONTEXT` | `violation_predicate = false`; the composed formula is `UNSAT` within this exact context/profile. |
| `UNKNOWN` | any outcome | No partial formula; composed result is `UNKNOWN`. |
| any result | `UNKNOWN` | No partial formula; composed result is `UNKNOWN`. |

The last two rows are intentionally conservative. In particular,
`path=UNSAT` plus `neutralization=UNKNOWN` remains `UNKNOWN`; the composition
layer never uses one decided operand to erase an upstream uncertainty.

`solve_candidate_violation_constraint()` revalidates the nested path formula,
path solver provenance/limits, neutralization evidence/context, candidate and
rule identity, canonical IDs/digests, the composition truth table, backend
identity, and new solver limits. The bounded Z3 adapter translates the copied
language-neutral path IR again and adds the Boolean violation predicate.
Native Z3 objects never enter the immutable public result.

The returned `ConstraintEvaluation.solver_result` answers only this one
versioned candidate-local formula:

- `SAT`: a path is feasible and the first profile did not establish effective
  neutralization for that tracked candidate;
- `UNSAT`: this exact composed formula has no model, either because the path is
  infeasible or the exact reviewed context/profile made the violation
  predicate false; and
- `UNKNOWN`: an upstream analysis was unknown, the formula was not fully
  encoded, or the bounded solver did not decide it.

Composed `SAT` alone is not a `Finding`, exploitability proof, remediation
authorization, or project verdict. A separate fail-closed boundary described
below decides whether sufficient complete evidence exists. The constraint records
`single_candidate_single_rule`, `path_and_context_bound_neutralization_only`,
`upstream_unknown_is_not_collapsed`, and `no_finding_or_security_verdict`.

## Candidate-local Finding and witness schemas 0.1.0

`derive_candidate_violation_witness()` copies the canonical first satisfying
path that is compatible with the candidate's ordered definition evidence and
contains the candidate source span. It never stores a Z3 or Tree-sitter native
object. The copied witness binds the exact constraint ID, formula digest,
evaluation digest, source digest, CFG node sequence, edge kinds, Boolean
literals, and explicit limitations.

`create_candidate_finding()` then enforces the only current eligibility path:

| Requirement | Required value |
|---|---|
| CFG, Data Flow, and Taint for the candidate function | `COMPLETE` |
| Rule execution | `COMPLETE` |
| Candidate-path evaluation | `SAT` |
| Candidate-violation evaluation | `SAT` |
| Neutralization outcome | `NOT_PRESENT` or `INEFFECTIVE_FOR_CONTEXT` |
| Candidate-violation witness | canonical and fully cross-validated |

An `UNSAT`, `UNKNOWN`, partial upstream result, missing witness, mismatched
digest, or forged path cannot create a Finding. `UNSAT` and `UNKNOWN` remain
owned `ConstraintEvaluation` records so later aggregation can report coverage
and uncertainty without fabricating a positive result.

The stable `finding_id` identifies the logical rule/candidate/source fact and
is independent of solver implementation identity. The separate
`assessment_id` changes when solver provenance, limits, exact evaluation, or
witness changes. The Finding copies exact source-to-sink evidence, recognized
neutralization evidence, all relevant schema/profile versions, canonical hard
bounds, and residual limitations. Its basis is
`BOUNDED_FORMAL_VERIFICATION` and its completeness is only
`COMPLETE_FOR_MODELED_SCOPE`; neither phrase means runtime exploitability or a
project verdict.

## VerificationResult aggregation schema v2

`aggregate_verification_result()` is language-general and receives an explicit
language, non-empty tuple of `RuleEvaluation` values, and tuple of local
Findings. It canonicalizes constraint, rule, uncertainty, and Finding order;
derives the whole-run execution status from rule execution states only; and
copies every solver `UNKNOWN` reason into namespaced uncertainty without
turning it into `UNSAT` or hiding it.

The aggregation enforces these ownership rules:

- every rule declares schema, stable ID, version, CWE, and execution status;
- every constraint ID is unique within its rule;
- `NOT_RUN` owns no solver evaluation;
- an incomplete rule states at least one execution reason;
- a complete rule contains only uncertainty derived from its owned solver
  `UNKNOWN` values;
- every Finding matches its rule ID/version/CWE, result language, exact SAT
  candidate-violation evaluation, solver identity, limits, formula digest,
  evaluation digest, witness, and logical Finding identity;
- every complete candidate-violation `SAT` owns exactly one Finding; and
- `UNSAT`, `UNKNOWN`, `PARTIAL`, `ERROR`, and `NOT_RUN` own no Finding.

`result_id` is a canonical SHA-256 identity over the exact ordered rules,
evaluation digests, Findings/assessments, execution status, uncertainties,
limitations, language, schema, and aggregation-bounds digest. The result also
copies its named hard bounds under profile
`aegis.verification-result.aggregation-bounds@1.0.0`. Its exact limitations
state `provided_rule_set_only`, `candidate_local_findings_only`,
`unknown_solver_results_remain_unresolved`, and explicitly prohibit project
security or runtime-exploitability claims. It contains no safe/vulnerable
project verdict.

## Fail-closed and resource policy

CFG budgets are 10,000 nodes, 20,000 edges, and a maximum recursively modeled
Boolean-condition depth of 256. Per-function Data Flow budgets are 10,000
definitions, 50,000 uses, 10,000 uncertainty facts, 200,000 reaching
relations, 200,000 stored fixed-point state pairs, and 1,000,000 worklist
steps. Taint adds limits of 1,000 source targets and 1,000 sink targets per
policy, 100,000 functions and 1,000,000 aggregate Taint facts per module,
50,000 relevant calls, 100,000 copied call arguments, 50,000
assignments, 10,000 emitted flows, 10,000 uncertainty facts, 200,000 stored
source/definition states, 1,000,000 propagation steps, and 1,000,000 indexed
fact inspections in each dependency/sink-join phase per function. Rule
application adds 100,000 candidates, 100,000 uncertainties, and 1,000,000 fact
inspections per module. Neutralization adds a 50,000-node function-syntax index,
512 inspected expression nodes, a 64-definition resolution depth, 64 evidence
records, 512 aggregate protected-source spans, 32 reason codes, and a
160-character reason-code limit per candidate. Exceeding a neutralization
analysis/output budget yields `UNKNOWN` with no partial facts; malformed
contracts still fail with a typed error. Finding output additionally bounds
copied definitions, witness nodes/literals, context evidence, target paths,
protected spans, limitations, and all copied text, and records those limits in
the Finding scope digest. Verification aggregation is separately capped at
10,000 rules, 100,000 evaluations per rule, 1,000,000 total evaluations,
100,000 Findings, 100,000 reasons per rule, 1,000,000 total reasons, and 4,096
characters per copied aggregation value. These values and their digest are
stored in `VerificationResult`. Exceeding any earlier construction budget
raises `VerifierResourceLimitError`; it does not return a truncated complete
result. `elif` alternatives are built iteratively so a long flat alternative
chain does not consume Python call-stack depth. Contract or provenance failures
raise typed verifier exceptions. Unexpected plugin exceptions are converted at
the general engine boundary rather than exposed as a partial success.

The local worker process supplies outer wall, CPU, and memory limits, and
`aegis scan` now runs project verification through that bounded process.
`aegis inspect` remains intentionally capped below verification. The CLI
depends on public engine APIs; `core_engine` never imports the local CLI.

## Current source layout

```text
verifiers/
|-- contracts/              result and language-plugin contracts
|-- cfg/                    immutable CFG values and validators
|-- data_flow/              immutable reaching-definitions values and solver
|-- taint/                  immutable policy/flow values and validators
|-- rules/                  versioned pre-solver rule definitions/results
|-- constraints/            solver-independent candidate-path Boolean IR
|-- violations/             composed candidate-violation IR and validators
|-- findings/               canonical witnesses and local Finding derivation
|-- solver/                 bounded backend contracts and pinned Z3 adapter
|-- neutralization/         shell contexts, outcomes, evidence, validators
|-- process_execution/      subprocess contexts, roles, evidence, validators
|-- interprocedural*/       bindings, multi-hop/return flows, constraints, and findings
|-- project_verification/   project input/config/result orchestration contracts
|-- family_coverage/        versioned CWE-family catalog, evidence, and gap contracts
|-- rule_catalog/           immutable built-in rule catalog
|-- rule_sdk/               manifests, registry, release gate, and policy materialization
|-- semantic_readiness/     bounded semantic-readiness evidence
|-- *_semantics/            comprehension, dynamic, exception, and literal boundaries
|-- languages/
|   `-- python/             Python CFG, flow, taint, process, and family accounting
|-- build_candidate_path_constraint.py  general constraint boundary
|-- solve_candidate_path_constraint.py  general bounded solver boundary
|-- analyze_candidate_neutralization.py general neutralization boundary
|-- analyze_module_process_execution.py general process-context boundary
|-- build_project_interprocedural_flow.py general resolved-call boundary
|-- analyze_project_interprocedural_taint.py general one-hop Taint bridge
|-- build_candidate_violation_constraint.py general composition boundary
|-- solve_candidate_violation_constraint.py general bounded solver boundary
|-- derive_candidate_violation_witness.py general witness boundary
|-- create_candidate_finding.py general local-Finding eligibility boundary
|-- aggregate_verification_result.py general result aggregation boundary
|-- build_module_cfg.py     general language-neutral boundary
|-- build_module_data_flow.py  general language-neutral boundary
|-- analyze_module_taint.py general language-neutral boundary
`-- README.md
```

The repository rule of one module-level production function per file applies.
Enums and dataclasses have dedicated modules; package `__init__.py` files only
export reviewed public APIs.

## Deferred milestones

The next implementation order after the closed M13.2 slice is:

1. join M13.2 sink evidence to reviewed process-execution/rule interpretation;
2. add return-to-caller propagation, then bounded recursion/cycle summaries;
3. model `raise`, `try`, handlers, and `finally` without weakening partial
   results;
4. add `with`, `match`, async, generator, and comprehension behavior;
5. build explicit project/module rule-execution orchestration above the
   aggregation contract; and
6. add separately reviewed CLI JSON integration and Linux/Docker/Windows
   closure.

The first Z3 slice answers only whether its narrowly encoded candidate path is
feasible. Because the separate neutralization evaluation is not part of that
formula, the path contract must preserve its explicit
`neutralization_not_modeled` limitation. `SAT` is evidence for that path
constraint, not proof of exploitability; `UNSAT` applies only to the encoded
formula; `UNKNOWN` or a timeout remains unresolved.

Neutralization will not be represented by a universal list of sanitizer
function names. Value transformation and execution-context separation are
different semantics. In particular, `shlex.quote()` is designed for Unix
shells and is not guaranteed correct for non-POSIX shells such as Windows.
Likewise, `subprocess.run(..., shell=False)` avoids implicit shell parsing in
the usual case, but a list is context-separated for this rule only when its
executable is fixed/trusted and untrusted data occupies separate argument
elements. If untrusted input selects the first element, command selection
remains possible. A single string with `shell=False` is platform-dependent and
must not be classified `CLEAN` merely because `False` is the default.

Authoritative references for this boundary are MITRE
[CWE-78](https://cwe.mitre.org/data/definitions/78.html), Python 3.12
[`os.system()`](https://docs.python.org/3.12/library/os.html#os.system),
Python 3.12
[`shlex.quote()`](https://docs.python.org/3.12/library/shlex.html#shlex.quote),
and Python 3.12
[`subprocess` security considerations](https://docs.python.org/3.12/library/subprocess.html#security-considerations).

Project-wide interprocedural security verification, patching, and CLI
integration must not be simulated before their underlying engine contracts
exist. M13.1 remains the neutral call-boundary fact layer; M13.2 is only an
explicitly selected one-hop Taint bridge over it.

## Verification

Run the current contract and vertical-slice tests:

```powershell
python -m unittest tests.unit.test_verifier_cfg -v
python -m unittest tests.unit.test_verifier_data_flow -v
python -m unittest tests.unit.test_verifier_taint -v
python -m unittest tests.unit.test_verifier_rules -v
python -m unittest tests.unit.test_verifier_solver -v
python -m unittest tests.unit.test_verifier_neutralization -v
python -m unittest tests.unit.test_verifier_violation_constraint -v
python -m unittest tests.unit.test_verifier_findings -v
python -m unittest tests.unit.test_verifier_process_execution -v
python -m unittest tests.unit.test_verifier_interprocedural -v
python -m unittest tests.unit.test_verifier_interprocedural_taint -v
python -m unittest discover -s tests -t . -v
```

The focused suite verifies result-state separation, immutable snapshot-only
input, parser provenance, deterministic equality, explicit future syntax,
branch/loop/return behavior, nested loop ownership, loop-`else` routing,
iterator exhaustion, native-object containment, rejection of forged ordering
and iterator edges, and the prohibition against `core_engine -> local`
imports. The Data Flow suite additionally verifies assignments, explicit
unbound paths, branch joins, loop fixed points, edge-sensitive `for`
exhaustion, local imports, mutation targets, unreachable code, partial
propagation, resource failure, deterministic equality, and forged-relation
rejection. The Taint suite verifies direct and multi-assignment paths, branch
merges, clean kills, nested direct calls, annotation-without-value behavior,
strict upstream partial handling, loop uncertainty, policy and provenance
rejection, resource failure, deterministic equality, IR endpoint validation,
and native-object containment.
The Rule suite verifies exact reviewed metadata, policy-content binding,
argument selection, candidate generation without solver/finding fields,
partial uncertainty propagation, clean/no-candidate behavior, deterministic
immutability, resource failure, and rejection of forged or malformed results.
The Solver suite verifies candidate-local SAT, literal contradiction UNSAT,
unsupported/cyclic/resource UNKNOWN, dynamic-evaluation non-correlation,
canonical formula hashing, solver provenance and limits, rejection before
native execution, and containment of Tree-sitter and Z3 native objects.
The Neutralization suite verifies all four local outcomes, explicit POSIX and
Windows behavior, fixed-command and command-selection boundaries, direct and
assigned sources, mixed quoted/raw values, canonical import identity,
alias/rebinding rejection, upstream uncertainty, resource exhaustion,
deterministic context hashing, forged-result rejection, and native-object
containment. It also covers conflicting imports, dynamic namespace hazards,
malformed/unhashable evidence, forged mechanism spans, and unexpected plugin
exceptions through typed boundaries.
The Candidate Violation suite verifies the complete composition truth table,
conservative propagation of every upstream `UNKNOWN`, native-solver bypass for
unencoded compositions, independent Z3 `SAT`/`UNSAT`/`UNKNOWN`, canonical
identity and formula provenance, immutable/native-free results, invalid limit
rejection, and pre/post-solver forgery rejection. The Finding suite verifies
the separate canonical witness, eligibility table, stable logical and exact
assessment identities, immutable/native-free output, bounded copied evidence,
rejection of forged paths/scopes/digests, and retention of `UNSAT`, `UNKNOWN`,
and partial outcomes without a Finding. The same focused suite verifies v2
aggregation status derivation, namespaced `UNKNOWN` preservation, exact
SAT-to-Finding ownership, deterministic result identity and bounds digest,
resource ceilings, and rejection of omitted Findings, ineligible Findings,
forged summaries, and rule-version mismatches. No suite emits a project
security verdict. The Process Execution suite separately verifies
`shell=True`, explicit shell interpreters under `shell=False`, executable
selection, `executable=` override behavior, argument separation, POSIX and
Windows profiles, Windows batch uncertainty, alias/profile limits, dynamic
options, exact upstream-flow ownership, deterministic/native-free output,
resource failure, and contract-forgery rejection.
The Interprocedural suite verifies same-file and cross-file positional/keyword
binding, positional-only and keyword-only rules, static versus dynamic
defaults, module-level caller ownership, deterministic input-order
independence, native-object containment, explicit resource failure, and
call-scoped deferral of decorated, variadic, expanded, class, and invalid
signature forms. It additionally rejects mismatched snapshots, forged output
parameter provenance, and a supplied CallGraph redirected to another valid
definition.
The Interprocedural Taint suite separately verifies same-file and cross-file
parameter seeding, caller and callee assignment chains, raw keyword-argument
indexing, clean boundaries, fail-closed module/partial scopes, exact policy
selection, resource failure, deterministic native-free evidence, and forged
output rejection. It does not exercise or claim return, recursive, CWE,
process-context, solver, Finding, or CLI integration.

The dated executable record for this milestone is
[`docs/evidence/verifier-taint-milestone-5-2026-08-13.md`](../../docs/evidence/verifier-taint-milestone-5-2026-08-13.md).
The first rule's executable record is
[`docs/evidence/verifier-rule-milestone-6-2026-08-13.md`](../../docs/evidence/verifier-rule-milestone-6-2026-08-13.md).
The first candidate-path/Z3 executable record is
[`docs/evidence/verifier-solver-milestone-7-2026-08-13.md`](../../docs/evidence/verifier-solver-milestone-7-2026-08-13.md).
The first context-bound neutralization record is
[`docs/evidence/verifier-neutralization-milestone-8-2026-08-13.md`](../../docs/evidence/verifier-neutralization-milestone-8-2026-08-13.md).
The first composed candidate-violation record is
[`docs/evidence/verifier-violation-constraint-milestone-9-2026-08-13.md`](../../docs/evidence/verifier-violation-constraint-milestone-9-2026-08-13.md).
The first candidate-local Finding record is
[`docs/evidence/verifier-local-finding-milestone-10-2026-08-13.md`](../../docs/evidence/verifier-local-finding-milestone-10-2026-08-13.md).
The first deterministic aggregation record is
[`docs/evidence/verifier-result-aggregation-milestone-11-2026-08-13.md`](../../docs/evidence/verifier-result-aggregation-milestone-11-2026-08-13.md).
The first subprocess execution-context separation record is
[`docs/evidence/verifier-process-execution-milestone-12-2026-08-14.md`](../../docs/evidence/verifier-process-execution-milestone-12-2026-08-14.md).
The first neutral argument-to-parameter record is
[`docs/evidence/verifier-interprocedural-milestone-13-1-2026-08-14.md`](../../docs/evidence/verifier-interprocedural-milestone-13-1-2026-08-14.md).
The first selected one-hop Taint bridge record is
[`docs/evidence/verifier-interprocedural-taint-milestone-13-2-2026-08-16.md`](../../docs/evidence/verifier-interprocedural-taint-milestone-13-2-2026-08-16.md).
The executable Rule SDK closure record is
[`docs/evidence/verifier-rule-sdk-milestone-19-2026-08-22.md`](../../docs/evidence/verifier-rule-sdk-milestone-19-2026-08-22.md).

## M19 trial and M20 closure: reviewed Python CWE-94

The Rule SDK has now been exercised with a genuinely different vulnerability
capability instead of a second command-injection rule. The closed rule
`AEGIS.PYTHON.CWE-94.EVAL-EXEC@1.0.0` models exact unshadowed built-in
`input()` flow to argument zero of `eval()` or `exec()` within one function.
It uses a separate `python_code_execution` context; shell identity and shell
neutralization are not reused.

The trial exposed and closed two extension gaps:

1. analysis-profile metadata previously stopped at the manifest; it is now
   embedded in the rule semantic digest and drives exact executable profile
   dispatch with compatibility checks;
2. the general Data Flow layer correctly remains partial around dynamic code
   namespace effects, so a bounded security bridge recovers only exact
   source-to-sink candidate-prefix evidence while preserving the wider
   uncertainty.

M20 promotes this exact bounded profile to `REVIEWED`, includes it in
`local/cli/cli_default_rule_registry.py`, and proves both `eval` and `exec`
through the real CLI. The profile's exclusions remain explicit: aliases,
lexical rebinding, wildcard imports, parser-visible dynamic namespace hazards,
runtime built-ins mutation beyond those visible facts, and interprocedural
flow are not silently claimed. Supported value flow may pass through `compile()`, while its
mode and secondary globals/locals arguments are not treated as neutralizers.
Future semantic expansion requires a new rule/profile rather than mutation of
`1.0.0`.

M20 also closes static identity at the two CWE-78 boundaries. The local
profile requires an unshadowed built-in `input` source and `os.system` reached
through a visible canonical `import os`. The interprocedural profile requires
the same built-in source proof and the existing canonical `subprocess` target
proof. Missing imports, rebinding, wildcard imports, or dynamic namespace
hazards become explicit `UNKNOWN`/`PARTIAL` results. A partial process
execution classification is propagated to project completeness through a
`process_execution_partial` limitation.

Authoritative semantics are MITRE
[CWE-94](https://cwe.mitre.org/data/definitions/94.html) and the Python 3.12
[`eval()`](https://docs.python.org/3.12/library/functions.html#eval) and
[`exec()`](https://docs.python.org/3.12/library/functions.html#exec)
documentation. The dated executable record is
[`docs/evidence/verifier-rule-sdk-cwe94-evaluation-2026-08-23.md`](../../docs/evidence/verifier-rule-sdk-cwe94-evaluation-2026-08-23.md).
The final closure record is
[`docs/evidence/verifier-rule-closure-milestone-20-2026-08-23.md`](../../docs/evidence/verifier-rule-closure-milestone-20-2026-08-23.md).
