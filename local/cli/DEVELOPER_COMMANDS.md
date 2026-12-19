# AEGis Internal CLI Commands

This file is the private development reference for commands used to build,
verify, and audit the local front end. These commands are intentionally hidden
from `aegis --help` and are not part of the end-user CLI contract. They may
change as internal architecture evolves.

## Inspect a front-end boundary

`inspect` executes the same production validation and parser contracts as
`scan`, but permits an explicit stopping boundary and bounded internal details.
It is read-only, never executes analyzed source code, does not bypass engine
resource limits, and never produces a security verdict.

```powershell
aegis inspect .
aegis inspect C:\path\to\project
```

The default boundary is `linking`.

## Validation boundary

```powershell
aegis inspect . --stage validation
```

Runs deterministic discovery and immutable snapshot validation. It does not
invoke a language parser.

## Parser boundary

```powershell
aegis inspect . --stage parsers
```

Runs discovery, validation, language selection, and normalized IR generation.
It does not perform project linking.

## Linking boundary

```powershell
aegis inspect . --stage linking
```

Runs the complete currently implemented front end through module linking and
Call Graph construction.

## Bound diagnostic details

```powershell
aegis inspect . --stage linking --limit 20
aegis inspect . --stage linking --limit 0
```

`--limit` accepts `0..1000` and defaults to `20`. It bounds each displayed
detail category only; it does not alter validation or parser security budgets.
A value of `0` keeps aggregate stage metrics without item details.

## Internal output and language controls

```powershell
aegis inspect . --language python
aegis inspect . --stage linking --format json --limit 100
aegis inspect --help
```

JSON uses the same deterministic report schema as the public CLI. Python is the
only registered language today; the explicit selector preserves the future
multi-language contract without implicit fallback.

## Isolation boundary

```powershell
aegis inspect . --isolation container --allow-unsigned-engine-image
aegis inspect . --isolation container --engine-image aegis-scan-engine:0.2.0 --allow-unsigned-engine-image
```

The hidden `--allow-unsigned-engine-image` switch is restricted to local image
qualification. Public Container use requires `--signing-key` plus
`--signature-bundle`. The image is never pulled and failure never falls back to
Process. Never use the bypass for a distributed or production image.

## Benchmark evidence (research only)

```powershell
aegis scan . --format json --benchmark-evidence
```

The hidden `--benchmark-evidence` switch on `scan` adds one extra top-level
`benchmark_evidence` block, schema `aegis.benchmark-evidence.v1`, carrying what
the public report only summarizes: the exact per-candidate solver decision for
every interprocedural candidate (SAT, UNSAT, and UNKNOWN alike, via
`ProjectVerificationResult.candidate_evaluations`), each finding's location and
solver provenance, every family-coverage gap reason code, and every named
limitation. It exists to support the scoring in
`docs/benchmarks/benchmark-protocol-v1.md`, never routine use.

The block is additive: omitting the flag reproduces the exact
`aegis.cli.frontend-report.v5` output, unchanged field for field.

Serialization lives in `local/benchmark/`, which allow-lists every emitted
field by hand rather than walking the dataclasses generically. That is
deliberate -- a generic walker would republish whatever a future contract
change adds to engine internals, with no review. Two disclosure rules apply
to everything it emits:

- Structured path fields are rewritten project-relative; anything escaping
  the project root becomes `<outside-project>`.
- Free text (`limitation.detail`, `gap.detail`, solver `reason`) is prose the
  engine composes, so it can embed a path mid-sentence. Every such field is
  passed through `redact_filesystem_paths` **before** truncation, replacing
  Windows drive paths, UNC shares, and POSIX home/system paths with
  `<redacted-path>`. Length-bounding alone does not stop this.

No source text is emitted, and every bounded collection carries an explicit
`*_truncated` flag plus the true pre-truncation count -- including
`target_path`, which is serialized as an object (`parts`, `part_count`,
`truncated`) so a clipped path can never be mistaken for a shorter, different
sink. Collection budgets are pinned to the engine's own ceilings
(`MAX_EVIDENCE_TARGET_PATH_PARTS == MAX_FINDING_TARGET_PATH_PARTS`,
`MAX_CANDIDATE_EVALUATIONS_PER_RESULT == MAX_INTERPROCEDURAL_PROCESS_EVIDENCE`)
so a project the engine accepts can never fail its own result contract.

The flag fails closed rather than degrading. It requires `--format json` (the
text renderer would discard the block); it refuses `--isolation container`
before any container is created, because the distributed
`aegis-scan-engine:0.2.0` image runs a v2-only worker; and the worker itself
rejects an evidence request for any command other than `scan`, since `doctor`
never runs the pipeline and `inspect` never reaches verification -- returning
`passed` with the requested block silently missing would be the worst
outcome. Requesting evidence switches the request to worker protocol
`aegis.frontend-worker/3.0.0`; ordinary scans still send byte-identical v2
requests (pinned as golden bytes in `test_benchmark_evidence.py`), so the
frozen image keeps working untouched. Container support requires rebuilding
and re-signing the image.

## Development rule

The hidden project-code preview runs the source-replayed cross-file CWE-94
development bridge in addition to the selected development rule policy:

```powershell
python -X utf8 -B -m local.cli scan C:\path\to\project --format json --isolation process --rule-policy development --experimental-project-code
```

The combination is deliberately strict: full verification, JSON, process
isolation and `--rule-policy development` are required. Container,
`--benchmark-evidence`, `--changed-only`, reviewed-policy and non-scan modes are
rejected before a worker or container starts. The output schema is
`aegis.cli.frontend-report.v7-preview`; it retains all SAT, UNSAT and UNKNOWN
records in `experimental_project_code` and preserves the base development pass
under `selected_policy_coverage`. An empty inventory remains inconclusive.

This is development diagnostics, not released coverage or permission to score
the frozen benchmark. It does not approve a patch or prove full-project safety.

Use `scan` for the end-user path. Use `inspect` only when validating a specific
boundary, investigating IR or linking facts, producing internal evidence, or
testing that later stages did not execute. A successful internal inspection is
still a structural result, never proof that the analyzed project is secure.
