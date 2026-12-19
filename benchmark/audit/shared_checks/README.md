# Shared lifecycle consistency checks

Read-only coordination checks, exposed through the stable command:

```text
python -B -m benchmark.audit.shared_invariants
```

Each production function has its own file. The original module remains an
import/CLI facade; its old `check_surface_axes_stay_in_scope` import is a
compatibility alias, not a promise of full analysis scope.

The checks verify the pinned engine and recorded results, declared harness
drift, complete pending-review state or exact retained-review transcription,
exact corpus membership and source
bytes, renderer parity, and the nominated target's structural placement.
Malformed inputs fail explicitly. Negative tests substitute reads in memory;
they never temporarily rewrite shared pins, declarations, or manifests.

The pending-state guard rejects populated review fields. For an already frozen
manifest, the separate transcription guard compares the complete membership,
neutral-ID/source mapping, human fields, expected behavior derived from those
fields, exact scoring flags, and retained exclusion metadata. Duplicate or
malformed records cannot disappear into a dictionary. Its JSON reader is
bounded and rejects duplicate member names. Neither path writes anything.

The historical output key `corpus v2 unadjudicated` stays stable for callers;
it now means this two-state structural check. Passing **does not authorize a
freeze or exclusion, establish independent/blinded review, or authenticate
v2 execution provenance**. Recorded attestations are checked for transcription,
not certified as true. The frozen manifest's execution flag is its retained
pre-execution snapshot, not a live progress indicator. Never clear human
reviews or rewrite a historical record merely to make this command pass.

Structural target facts resolve only the generator's simple import spellings
and source/function ownership. They are not a general dataflow analysis,
proof of reachability, human adjudication, or a security verdict. Exact source
parity keeps that narrow helper tied to the reviewed renderer.

These are repository consistency checks, not an authenticity boundary against
someone who can rewrite the checks, pins and evidence together. Frozen image
signature verification remains a separate execution requirement.

## Retained v2 result protection (added after execution)

`retained v2 results immutable` independently anchors the raw observations and
analysis published in `90284ea2c95232d5e3fb3d78a3f3257ed6c1e480`. The existing
v1 shared pin remains untouched. The two files were matched to that commit's
blobs before these anchors were added. Checks reject missing, linked,
size-changed and same-size byte-changed files, using bounded streaming reads.

This is a **retrospective preservation gate**, not a gate enforced during the
v2 run, approval of the analysis, proof of blind review, or reconstruction of
the missing execution identities. It does not repair registration drift.
Corrections must be separately dated artifacts retaining these originals.
Like the other filesystem checks, it is not a hostile concurrent-filesystem
TOCTOU boundary or a signature. Tests inject isolated streams and metadata;
they never rewrite a shared result file, manifest, review state or pin.
