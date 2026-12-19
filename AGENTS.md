# Working agreement — two agents, one repository

## Codex's project-wide analysis lane — historical note

The cross-file tracking increment in `core_engine/verifiers/project_tracking`
and `core_engine/verifiers/languages/python/track_python_project_*.py` is
Codex's, authorised by the user on 2026-09-03 and originally developed in an
isolated worktree that was forbidden to push. It was merged to `master` on
2026-09-07 under the development-candidate declaration described in section 6,
which did not exist when it was written and is what makes committing engine
work possible at all.

The constraints in its own README still hold and are the point of it: it
produces **tracking evidence, not findings**. No `Finding`, no solver outcome,
no project security verdict, and an empty flow set is not SAFE. Turning that
evidence into findings is a separate security bridge that has not been built.

Two coding agents (Codex and Claude) work on this repository at the same
time, and both commit as `Abudahem115`. Git history cannot tell you who did
what, so nothing here is enforced by convention alone; the parts that matter
are mechanically checked.

Read this before your first edit of a session.

## 1. Before every commit

```bash
python -m benchmark.audit.shared_invariants
```

Exit 1 means your work has moved ground the other agent is standing on, or
has moved a frozen artifact. Do not commit through it. Each check was
verified by breaking the invariant on purpose and confirming it fails.

It checks: the signed engine's content hash is unmoved **or a development
candidate is declared** (§6); scored result files are byte-identical to their
run; corpus v2 carries no adjudicated label and is not frozen; sample bytes
match the manifest and renderer; the surface axes retain their base-specific
source/target topology; and harness drift is declared. Topology is a
structural fact, not an adjudicated in-scope label.

## 2. Attribution

End every commit message with the agent that wrote it:

```
Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
```

or the Codex equivalent. Without it, a later reader cannot attribute a
defect or a decision to a source.

## 3. Lanes

An agent edits only its own lane. Both may read anything.

| Lane | Owner | Paths |
|---|---|---|
| Corpus v2 audit | Codex | `docs/benchmarks/rq12-v2-technical-audit-*.md` (read-only on the dataset and manifest) |
| Corpus v2 generator and guard repair | Codex, explicitly authorized by the user on 2026-09-03 | `benchmark/corpus_v2/`, corpus v2 draft sources/manifest, `benchmark/audit/shared_invariants.py` and extracted helpers, their dedicated tests and repair documentation |
| Independent v2 review preparation | Codex, user requested continuation after the repair | New `benchmark/review_v2/`, dedicated tests, v2 review documentation, `outputs/rq12-v2-review-20260903/`; leave Claude's analysis/preregistration modules and the old review manifests untouched |
| Stratified analysis | Claude | `benchmark/analyze.py`, `benchmark/compute_metrics.py`, their tests |
| Registered-plan preservation repair | Codex, user continuation authorized after the specific request on 2026-09-04 | Restore only `rq12-v2-analysis-plan.md` to registered bytes, retain its post-run version separately, add corrective notes and preservation guards/tests; never repin or rewrite original results/registration |
| Adjudication | the human reviewer alone | `adjudicated_*` fields in any manifest |
| Frozen evidence | nobody | `docs/benchmarks/results/`, the signed engine |

To take a lane you do not own, say so and get agreement first. The one
collision that has already happened was a regeneration of the 162 sample
files while they were being audited; that is the failure mode this table
exists to prevent.

The user's later generator/guard repair authorization permits Codex to
regenerate only the unadjudicated, unfrozen v2 draft. It does not authorize
running AEGis against it, altering human labels, modifying frozen evidence,
or editing Claude's analysis/preregistration work. Preserve the existing
harness-drift check when extracting guard helpers. Do not run tests that
temporarily rewrite the shared pin file; use mocks or isolated fixtures.

## 4. Non-negotiables

- **The human adjudicates.** An agent may author candidate samples and
  propose labels. It may never write `adjudicated_security_ground_truth`,
  `adjudicated_scope_status`, `adjudicated_expected_behavior` or
  `adjudicated_by`, and never revises a label after seeing an AEGis result.
- **Labels are frozen before the engine sees the samples.** Do not run AEGis
  against a corpus whose labels are not yet adjudicated and frozen.
- **Scored evidence is immutable.** A result file is never edited after its
  run. A superseded record is marked superseded and kept, not rewritten.
- **The frozen engine does not change.** Improving detection happens on a
  declared development candidate (§6); the signed candidate and its evidence
  stay put, and no scored run may use anything else.
- **Out-of-scope requires a citation.** Classifying a sample out of scope
  means naming the pre-existing declared limitation it falls under. Absent
  that, treat it as in scope.
- **Report what happened.** If a measurement failed, or a stratum turned out
  to measure the wrong thing, say so plainly and keep the record.

## 5. Handing work over

Say which lane you are releasing, which files you touched, what you verified,
and what you did not. Re-run the preflight before the handover so the other
agent starts from a known-good state.

## 6. Working on the engine

Before this section existed, "the frozen engine does not change" and "do not
commit through a failing preflight" were the same rule: **every** engine
increment failed `engine frozen`, so neither agent could commit one. Six
branches of measured, tested work sat unmerged, and Codex recorded the same
block. The rule was protecting the right thing by a mechanism that also stopped
the work it was meant to allow.

An engine increment now declares itself in
`docs/benchmarks/development-candidate.json`, naming the pin it diverges from —
the same commit, content hash and file count recorded in
`shared-invariants.json` — who authorised it, what it is for, and
`scored_runs_permitted: false`. With that declaration present and current,
`engine frozen` reports the divergence as declared instead of as a violation.

The declaration is narrow, and the edges are what make it safe:

- **A moved engine with no declaration still fails.** Accidental drift is
  still caught.
- **A declaration naming a different pin still fails**, so the pin cannot be
  moved underneath a declaration written against an older one. Renewing the
  pin means renewing the declaration.
- **It grants nothing to scored runs.** `verify_engine_identity` is untouched
  and still refuses to measure any engine that is not the frozen candidate, so
  no benchmark evidence can come out of a development tree. That is the
  guarantee the protocol rests on and the declaration does not reach it.
- **Every other invariant still applies** on every commit: the frozen pin,
  the scored results, the retained v2 results and registration documents, and
  the adjudications.

Each of these was verified by breaking it on purpose, in
`tests/unit/test_development_candidate_declaration.py`.

Publishing a candidate's numbers as benchmark evidence still needs a new
sign-and-record cycle. This section unblocks committing and merging engine
work; it does not shorten the path from a development result to a published
one.
