"""Retrospective anchors; never rewrite a registration to bless later changes."""

# Original plan/registration are retained at 90284ea. The post-run plan was
# introduced by d6c1a31 and is now preserved separately, not silently discarded.
# These guards were added AFTER the run. They do not repair methodological gaps.
RETAINED_V2_REGISTRATION_DOCUMENTS = (
    (
        "docs/benchmarks/rq12-v2-analysis-plan.md",
        7711,
        "aff30ca6b533e3dbda2450d93b71df339caf37e1eaedc73da8b4a329aa8f90f0",
    ),
    (
        "docs/benchmarks/rq12-v2-preregistration.json",
        19114,
        "3e06b271b92b27928e269a1ea12640ace4b53dbecd5ac9fca2a2bd2860a0693f",
    ),
    (
        "docs/benchmarks/history/rq12-v2-analysis-plan-postrun-d6c1a31.md",
        8183,
        "92181ad4b1396cd5805166b206608e4970e00089064aadc558b8a2a0ea6fd01e",
    ),
    # All five documents named by the original registration are byte-anchored,
    # not merely parsed for semantic consistency. Values copied from that
    # already-anchored registration, never recomputed to bless current edits.
    (
        "docs/benchmarks/rq12-v2-exclusions.json",
        3589,
        "94fe96df963aa62e3dcc95d85a962e9649330150910d0e58a6abe5ebe6513f70",
    ),
    (
        "docs/benchmarks/rq12-v2-manifest.json",
        305316,
        "50a05aadfc93b30cce883c2d26fe548cea58f91c6e181fec7e13f23fbe322148",
    ),
    (
        "outputs/rq12-v2-review-20260903/curator-key.DO-NOT-REVIEW.json",
        31085,
        "639a1c3bd34a420740c38d705f512061435647af9ac929e7afa3a46a34c9e56e",
    ),
    (
        "outputs/rq12-v2-review-20260903/terminal.review.json",
        146957,
        "f69bd39930b7e42f92c0280d49d97c1b37578da4f7e1a10a8ffabe6e3d94e4f4",
    ),
)
