# Independent corpus-v2 review route

Prepare a human review and check its response. This package does not run a
parser/verifier, assign human labels, update manifests, freeze an experiment,
or authorize Docker. The frozen v1 review route is unchanged.

## Start the interactive review in CMD

The user requested a one-sample-at-a-time terminal workflow on 2026-09-03.
This is the active entry route; do not also fill the grouped CSV or workbook
for the same review. The group-expansion route is not called or changed.

```bat
cd /d C:\Projects\aegis\aegis-workspace
.\.venv\Scripts\python.exe -X utf8 -B -m benchmark.review_v2 review
```

Enter your name, confirm the actual date, read the assumptions and truthfully
declare prior exposure. Each sample is displayed in full with line numbers,
a neutral ID and source hash, without proposed labels or AEGis outputs.

- Security: `1` = vulnerable, `2` = safe.
- Scope: `1` = in_scope, `2` = out_of_scope.
- `h` displays frozen scope references; an exclusion requires their IDs and
  your code-specific reason. Reference membership is not semantic validation.
- `y` saves **only after** the complete decision and attribution are shown;
  `r` starts that decision again. `s` skips without changing it.
- `d` at the security prompt records a reason for discussion without
  inferring security or scope. `q` / Ctrl+C stop without saving the current
  unconfirmed answer. Previously saved answers remain.
- Repeat the same command to resume at the first untouched sample. Use
  `--review-id R2-0001` to explicitly revisit a recorded/disputed decision.
  A confirmed revision replaces that row; this is a mutable pre-freeze
  response file, not an append-only authenticated audit log.

```bat
.\.venv\Scripts\python.exe -X utf8 -B -m benchmark.review_v2 status
.\.venv\Scripts\python.exe -X utf8 -B -m benchmark.review_v2 review --review-id R2-0001
```

The default state is `outputs/rq12-v2-review-20260903/terminal.review.json`.
No Excel export is needed. `status` validates that JSON read-only with the
same per-sample validator as the CSV route; it also reports untouched and
discussion counts. It returns 1 for pending work, not a tool failure. A
review session returns 0 on normal stop, **not** on corpus closure.

Prior exposure or disputed assumptions retain the human assessment as
`NEEDS_DISCUSSION`, not blind approval. An already disclosed exposure cannot
be erased by resuming. Another reviewer must use a separate `--state` file
ending in `.review.json` under a subdirectory of `outputs/`. It must not be
passed to the existing v1/group importer. A read-only adjudication adapter is
separate from the recording UI; nothing here finalizes a manifest.

Input/source/policy identity is checked on startup and again after each
confirmation. A session lock prevents concurrent writers using this command;
an atomic same-directory replacement preserves old bytes if replacement
fails. An unexpected external edit refuses the save rather than overwriting
it. This does not defend against a malicious process controlling the user's
filesystem or authenticate the reviewer. Do not edit the sidecar externally
while reviewing. If the process is forcibly killed, investigate the stale
`.review.json.lock` before removing only that lock after confirming no writer
is active; there is no automatic unlock/force-overwrite switch.

## Optional workbook route (not required for terminal review)

```powershell
.\.venv\Scripts\python.exe -B -m benchmark.review_v2 prepare
.\.venv\Scripts\python.exe -B -m benchmark.review_v2 check --csv outputs/rq12-v2-review-20260903/human-review.csv
```

`prepare` writes only to a new directory under `outputs/`; it refuses to
overwrite an existing packet or a possible human review. `--output` selects
another new subdirectory. The Excel form is built from `reviewer-model.json`;
the Python command does not require an Excel authoring library in the project.

Supply `reviewer-source.md` and the blank workbook to the human. Export the
workbook's Review sheet to CSV UTF-8, comma-separated, with the exact 12-column
header in `constants.CSV_FIELDS`. There are no hidden answers or proposed
decisions. Keep the curator key, original label-bearing manifest and earlier
diagnostic outcomes out of the review. The key is separated by purpose/name,
not protected by an OS access control.

`check` reconstructs the expected packet from the pinned draft and policy
files, compares packet/key/source handout byte-for-byte, then reads one bounded
CSV snapshot for parsing and hashing. Both packet identity and per-source
hashes are checked. It is read-only, including on failure.

Exit codes: 0 = all rows structurally complete; 1 = pending, disputed, missing
or invalid decisions; 2 = input/identity/CSV refusal. Even exit 0 returns
`frozen: false` and `experiment_authorized: false`. The command verifies
recorded attestations, not the identity, honesty or semantic accuracy of the
human. A source-level review and governance acceptance remain necessary.

Every `out_of_scope` judgment requires a supplied policy ID and code-specific
reasoning. The checker validates reference membership, not whether the
reference actually excuses the sample. If another declaration is needed,
leave `NEEDS_DISCUSSION`; review the frozen evidence and version the packet
before accepting that citation. Never infer scope from observed tool misses.

Changing source, order, context or policy changes packet identity. Do not
silently relabel a reviewed packet afterward. Review responses live in a
sidecar, so the shared draft guard remains in force and the original manifest's
human fields remain null until an explicitly approved transition.

See `docs/benchmarks/rq12-v2-review-protocol.md` for assumptions, blinding
limits and the handoff to the separate registration/analysis lane.

## Read-only analysis adapter

`load_review_v2_adjudications(repository_root, state_path)` loads the retained
pre-freeze packet and curator mapping next to the state, validates the complete
terminal state, and returns a deterministic `dict[sample_id, record]`. Each record contains only
the approved status, reviewer, review date, security ground truth, scope status
and sorted policy reference IDs required by the analysis lane. It never reads
proposed labels, writes a registration, changes a manifest, freezes the corpus
or authorizes an experiment.

The loader is an internal Python boundary rather than another reviewer CLI
command. It must be consumed only after an independent audit accepts the exact
terminal-state digest. A structurally complete review is not by itself proof
that every human judgment is semantically correct.

The retained packet and key are pinned by independent SHA-256 constants, not
only self-reported digests. Current source bytes and complete policy files are
rechecked, with bounded reads and no linked dependencies. This lets read-only
`status` work after manifest freezing without rewriting review history. The
`prepare`, `review`, and CSV `check` routes still require the original draft:
they refuse after freezing rather than permitting post-result relabelling.

## Declared non-blind expert-pilot adapter

If the reviewer saw proposed labels before reviewing this revision, the state
must not be relabelled as blind. The separate
`adjudications_from_exposed_review_v2(...)` boundary preserves the original
human rows and emits `review_mode = NON_BLIND_EXPERT_PILOT`,
`independent_blind_review = false`, a global exposure declaration, the exact
state-payload digest, and an explicit list of every excluded discussion row.

This path fails closed unless the declared exclusions equal every non-approved
row and each excluded row retains `prior_exposure`. Included rows must still be
approved, attributed, dated, semantically labelled, and carry the required
scope citations. It never makes a review blind, approves an exclusion, freezes
the corpus, authorizes execution, or upgrades the pilot into an independent
benchmark. Those remain separate governance decisions.
