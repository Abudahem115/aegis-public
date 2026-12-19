# Conditional project-code CLI preview

This development-only bridge exposes the bounded cross-function CWE-94 policy
increment without changing the released scan contract. It consumes the
`FileSnapshot`/module pairs already captured by the full frontend; it does not
reopen, import or execute the project. Core code never imports this package.

```text
captured snapshots + modules
          |
   project taint tracking
          |
   source/builtin identity
          |
   correlated path predicates -> path SAT / UNSAT / UNKNOWN
          |
   conditional policy + checked syntax witness
          |
   DISTINCT violation constraint -> SAT / UNSAT / UNKNOWN
          |
   exhaustive diagnostic projection -> v4 worker -> v7-preview CLI JSON
```

## Run from the current development candidate

In CMD, use the repository as the working directory so Python imports the
declared development candidate rather than an older installed entry point:

```bat
cd /d C:\Projects\aegis-workspace
C:\Projects\aegis-workspace\.venv\Scripts\python.exe -X utf8 -B -m local.cli scan C:\path\to\project --format json --isolation process --rule-policy development --experimental-project-code
```

Use independently authored development fixtures. This is not an instruction to
run on an unadjudicated corpus or start a registered experiment. The flag is
intentionally hidden from ordinary help. JSON and a complete process-isolated
scan are required; container, benchmark-evidence, changed-only, inspect and
doctor combinations are rejected. Excluded directories retain ordinary scan
semantics: excluded code is not analyzed. Unsupported unresolved dependencies
are not inferred to be safe. Python is the only adapter in this increment.

## Meaning of the output

- `schema_version = aegis.cli.frontend-report.v7-preview` identifies the
  controller-decorated opt-in report, not a released schema migration. The raw
  worker payload has the distinct schema
  `aegis.frontend-worker.project-code-report/1.0.0`; it is validated before the
  controller adds execution provenance under
  `aegis.cli.frontend-report.v7-preview-controller`. The public v7-preview
  identity is assigned only after configuration and full-project scope
  provenance are attached and the decorated report passes its own validator.
- `selected_policy_coverage` preserves the exact development-policy coverage
  summary produced before the separate project-code pass.
  Existing stages and rule details still describe that selected policy pass.
- `experimental_project_code` is the separate conditional-policy result:
  all observable records (including UNSAT and UNKNOWN), findings, policy,
  assumptions, source/sink digests and relative coordinates, call chains,
  solver versions/limits, and distinct path/violation identities.
- `coverage` combines the finding counts without claiming exhaustive coverage.
  This is a sum of policy findings, not a deduplicated count of vulnerable sinks:
  the selected and experimental policies can report the same location.
  At least one finding yields exit **1**; otherwise this experimental mode yields
  **6**, inconclusive, including an empty record set. Completeness stays PARTIAL.
  Failure to analyze/serialize returns an error, not a partial success report.

The policy explicitly disallows externally controlled **call syntax** supplied
to builtin eval/exec operand zero. A fresh violation SAT establishes that the
modeled conditional trace admits a value prohibited by that development policy.
It does not establish malicious effects or an exploit, invocation of a source
function at runtime, or full-project safety. A path SAT by itself is never a
finding. UNSAT excludes only the encoded trace. Effective positive literal
restrictions and unsupported contexts remain UNKNOWN. Neither the signed engine
nor the frozen CWE rule scope is broadened by this feature.

Source spans use zero-based lines/columns and half-open byte offsets inherited
from the engine. The projection is deliberately not full replayable engine
evidence: source text, guard literals, witness text and internal expressions are
not emitted. Use the core result and source-replay validator for that boundary.
No patch proposal or patch acceptance is created here.

## Trust and resource boundaries

Protocol v4 accepts exactly v2's keys plus `rule_policy: development` and
`experimental_project_code: true`.
Default v2 and benchmark v3 requests retain their exact previous wire bytes;
v4 success and failure responses are explicit and checked by the controller.
The current parser implementation identity already separates this declared
development candidate from the signed candidate's cache entries. Ordinary
v2/v3 request bytes are unchanged; the preview does not invent a second cache
format.
The existing bounded worker
process supplies wall-clock/CPU/memory limits and a 16 MiB response cap; the
solver also retains its per-constraint budgets.

The diagnostic inventory refuses to truncate beyond the engine's 256-assessment
ceiling. Before success serialization, the worker independently rebuilds the
selected-policy report and the complete conditional result from captured
snapshots, replays every solver decision, and requires byte-for-byte equality
with the projection. Rehashed record omission, selected-policy Finding
omission/injection and altered provenance therefore fail before a success
envelope is written. The controller then checks the raw schema, structural
consistency, SAT-to-finding mapping, all five mandatory phase timings, and the
separate decorated schema.

This is not a signature verifier and does not authenticate an arbitrary
historical JSON document. The source binding is established inside the bounded
trusted worker during the live run; public digests alone are never described as
proof against an adversarial replacement of that worker. Native solver failures
do not return a shortened success inventory.

Docker qualification, a signed development image, registered evaluation,
broader flow coverage, and patch safety + behavior + integration acceptance
remain separate gates. This directory is not a claim that those gates are closed.
