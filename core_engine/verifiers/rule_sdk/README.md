# AEGis Verifier Rule SDK

This package is the executable extension boundary for adding versioned
security rules to AEGis. It is not a directory template and it does not invent
analysis semantics. It binds an existing `TaintRuleDefinition` to immutable
dispatch metadata, assurance evidence, explicit limitations, and a reviewed
release gate; stores those bindings in a deterministic registry; and
materializes the exact rule set consumed by `PythonProjectVerifier`.

The governing rule is:

> A rule may reuse an implemented analysis profile without modifying the
> verifier orchestrator. A vulnerability that requires new semantics must add
> and review that capability first; registration alone never implies support.

## Boundary and data flow

```text
Rule factory
    |  TaintRuleDefinition
    v
create_rule_manifest()
    |  semantic digest + pipeline + profile + maturity + evidence
    v
create_rule_registry()
    |  ordered, duplicate-free, immutable exact-version map
    v
build_python_project_verification_config_from_rule_registry()
    |  release gate + explicit pipeline dispatch
    v
python_intraprocedural_analysis_components()
    |  exact implemented profile -> taint adapter + context + neutralization adapter
    v
PythonProjectVerifier
    |  existing CFG / Data Flow / Taint / Solver / Finding contracts
    v
ProjectVerificationResult
```

The SDK depends on public verifier contracts. Validation, parsers, linking,
and verifier stages do not import the local CLI. The CLI owns its product
policy and selects reviewed rules from
`local/cli/cli_default_rule_registry.py`.

## Public contracts

| Contract | Purpose |
|---|---|
| `RuleReference` | Exact `(rule_id, rule_version)` lookup; no `latest` alias or fallback. |
| `RuleManifest` | Binds exact rule semantics to a pipeline, analysis profile, release state, limitations, and evidence. |
| `RuleRegistry` | Immutable mapping of unique exact references to validated manifests. |
| `RulePipelineKind` | Explicit intraprocedural or interprocedural dispatch; rule names are never inspected. |
| `RuleReleaseState` | Separates `EXPERIMENTAL` development rules from `REVIEWED` product rules. |

`RuleManifest.definition_sha256` hashes the complete rule definition,
including its analysis-profile identity, taint-policy digest, and sink
argument selections. The manifest
ID then hashes that definition digest together with dispatch, profile,
maturity, limitations, and evidence. The registry ID hashes every ordered
manifest ID. `PythonProjectVerificationConfig.config_id` also includes each
rule-definition digest, so changing rule semantics without changing the
declared version still changes the run configuration identity.

These digests provide deterministic integrity and provenance. They are not
digital signatures and do not establish the trustworthiness of a third-party
author.

## Current implemented profiles

The engine contains three reviewed Python profiles. The local product registry
selects all three under pinned policy `2.0.0`:

| Rule | Pipeline | Analysis profile | Current scope |
|---|---|---|---|
| `AEGIS.PYTHON.CWE-78.OS-SYSTEM@1.0.0` | intraprocedural | `aegis.python.cwe-78.os-system.full-pipeline@1.0.0` | Local `input()` flow to `os.system` argument zero under the reviewed command-context model. |
| `AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND@2.0.0` | interprocedural | `aegis.python.cwe-78.subprocess-shell.interprocedural.full-pipeline@2.0.0` | Cross-function flow to reviewed shell-enabled `Popen`, `call`, `check_call`, `check_output`, and `run` shapes. |
| `AEGIS.PYTHON.CWE-94.EVAL-EXEC@1.0.0` | intraprocedural | `aegis.python.cwe-94.eval-exec.full-pipeline@1.0.0` | Exact unshadowed built-in `input()` to exact built-in `eval`/`exec` argument-zero candidate-prefix analysis. |

`local/cli/cli_rule_policy_lock.py` pins every rule-definition digest,
manifest ID, the complete registry ID, and the materialized project-config ID.
The CLI fails closed if any identity changes without an explicit policy-version
revision. These identities freeze the exact profiles; they do not enlarge
their declared scope.

An analysis-profile identity is now both an auditable semantic binding and an
exact runtime dispatch key. It is part of `TaintRuleDefinition`, its semantic
digest, and the manifest cross-check. The Python dispatcher accepts only
implemented `(profile_id, profile_version)` pairs and verifies compatible CWE,
source, sink, and argument semantics before execution. Unknown profiles or
incompatible rule semantics fail through `VerifierContractError`; they do not
fall back to another capability.

## Adding a rule that reuses an implemented capability

1. Create one rule factory in its own file under the language rule package.
   The function must return a validated immutable `TaintRuleDefinition`.
2. Give the rule a permanent ID and explicit semantic version. A semantic
   change requires a version change even though the digest would detect an
   accidental omission.
3. Declare exact source call targets, sink call targets, and sink argument
   indices. Do not use wildcard target identities.
4. Put the exact implemented `analysis_profile_id` and
   `analysis_profile_version` in the rule definition. Reusing a profile is
   permitted only when its runtime compatibility checks accept the rule's
   CWE, source, sink, and argument selections.
5. Create a `RuleManifest` with `create_rule_manifest()`. Its profile fields
   must exactly equal the profile embedded in the rule definition.
6. Keep the rule `EXPERIMENTAL` while developing it. Experimental selection
   requires `allow_experimental=True` and is forbidden by the product CLI.
7. Add the manifest explicitly to the owning registry. There is no directory
   scanning, import-string loading, entry-point discovery, or implicit latest
   version.
8. Run the conformance and engine tests listed below.
9. Promote to `REVIEWED` only after adding at least one stable evidence
   reference and reviewing the declared limitations. Promotion changes the
   manifest and registry IDs.
10. Add the exact `RuleReference` to the product policy only after review.

Minimal authoring shape:

```python
rule = build_my_validated_taint_rule()
manifest = create_rule_manifest(
    definition=rule,
    pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
    analysis_profile_id=rule.analysis_profile_id,
    analysis_profile_version=rule.analysis_profile_version,
    release_state=RuleReleaseState.EXPERIMENTAL,
    limitations=("Exact bounded limitation.",),
    evidence_references=(),
)
registry = create_rule_registry((*existing_manifests, manifest))
```

This code registers a rule. Configuration construction and Python runtime
dispatch separately prove that the exact profile exists and accepts the
declared semantics. Product review is still required before the rule becomes
default policy.

## Adding a vulnerability that needs new semantics

Do not force a new CWE into the closest existing profile. First implement a
new, bounded capability adapter and its evidence:

1. Define the source and sink semantics from authoritative references.
2. Decide whether the flow is intraprocedural, interprocedural, or requires a
   new pipeline kind.
3. Implement language-specific extraction from `FileSnapshot.content` only.
4. Reuse CFG, Data Flow, Taint, solver, and Finding contracts where their
   semantics match; do not duplicate them in the rule package.
5. Add explicit unsupported and resource-limit outcomes. Unsupported syntax
   must never silently become `COMPLETE`, `UNSAT`, or clean.
6. Prove configured source and sink identities against parser bindings and
   imports; lexical ambiguity must become `UNKNOWN`/`PARTIAL`.
7. Give the implemented capability a stable analysis-profile ID and version.
8. Add positive, negative, ambiguous, partial, forged, resource-limit,
   deterministic, and native-object-containment tests.
9. Only then create and register the rule manifest.

The CWE-94 implementation exercised this path. The ordinary Data Flow contract remains
`PARTIAL` around `eval`/`exec` because dynamic namespace effects are real. A
small security bridge consumes those neutral facts and recovers only the
candidate prefix ending at the exact sink. It does not mark the whole function
complete and does not remove the original uncertainty. The finding scope
therefore records a distinct `python_code_execution` context, no shell
profile, and explicit exclusions for aliases, rebinding, runtime built-ins
namespace mutation, wildcard imports, parser-visible dynamic namespace
hazards, and interprocedural flow. Supported value flow may pass
through `compile()`, but compile mode and secondary globals/locals arguments
are not treated as neutralizers.

The current interprocedural classifier remains intentionally specific to the
reviewed shell-command profile. A new interprocedural vulnerability is not a
configuration-only change until its own classifier and downstream semantics
exist. The SDK makes that limitation visible; it does not bypass it.

## Mandatory conformance matrix

Every new production rule must prove all of the following:

- canonical rule, definition, manifest, registry, and config IDs are stable;
- direct mutation is impossible and caller-owned mappings are defensively
  copied;
- duplicate IDs, malformed versions, invalid sinks, and forged digests fail
  before analysis;
- exact-version lookup has no fallback;
- experimental rules cannot enter the default product configuration;
- the declared pipeline receives the rule without rule-ID sniffing in the
  SDK;
- a positive supported fixture reaches the expected candidate and Finding;
- a negative supported fixture produces no Finding;
- unsupported or ambiguous semantics remain partial or unresolved;
- reordered inputs produce identical ordered outputs;
- resource ceilings fail through typed verifier boundaries;
- no Tree-sitter `Tree`/`Node`, Z3 native object, mutable mapping, or plugin
  runtime object escapes into result contracts;
- focused verifier tests, the complete suite, `ruff`, `pyright`, and a real
  `aegis scan` pass.

`tests/unit/test_rule_sdk.py` is the registry, policy-lock, and release-gate conformance
example. Its
additional test-only rule is deliberately `EXPERIMENTAL`: it proves registry,
release-gate, dispatch, and fail-closed behavior without claiming a second
production vulnerability. `tests/unit/test_rule_sdk_cwe94.py` is the reviewed
new-capability suite: it covers `eval`, `exec`, a literal negative, an
infeasible `UNSAT` path, shadowed built-ins, profile forgery, release isolation,
and deterministic output.

## Security invariants

- Registration is explicit and local; importing an untrusted directory cannot
  activate a rule.
- Rules are addressed by exact ID and version.
- Registry and manifest state are immutable defensive copies.
- Semantic rule content participates in deterministic configuration identity.
- `REVIEWED` requires evidence, but evidence paths are provenance labels, not
  filesystem authority and are never opened by the SDK.
- Release state is enforced before project configuration is constructed.
- Registry success is not a vulnerability verdict and not proof that an
  analysis profile is implemented.
- The SDK never applies remediation and never authorizes repository writes.

## Verification commands

```powershell
python -m unittest tests.unit.test_rule_sdk -v
python -m unittest tests.unit.test_rule_sdk_cwe94 -v
python -m unittest tests.unit.test_verifier_rules -v
python -m unittest tests.unit.test_project_verification -v
python -m unittest tests.unit.test_python_project_verifier -v
python -m unittest tests.unit.test_one_function_per_file -v
python -m unittest discover -s tests -t .
ruff check .
pyright
aegis scan .
```

The M20 closure record is
`docs/evidence/verifier-rule-closure-milestone-20-2026-08-23.md`. The
authoritative implemented security scope remains
`docs/security_assurance_baseline.md`. Adding a manifest does not expand that
scope until the new rule has complete executable evidence and the baseline is
updated explicitly.
