"""Version manifest and static scope limitations for project-level verification."""

# 0.3.0: ProjectVerificationResult gained the required candidate_evaluations
# field, and result_id now commits to its full content. Both are breaking:
# a 0.2.0 result cannot be constructed against this contract, and no 0.2.0
# result_id reproduces under it. Never reuse 0.2.0 for either shape.
PROJECT_VERIFICATION_SCHEMA_VERSION = "0.3.0"

PROJECT_VERIFICATION_LIMITATIONS = (
    "Scoped to the interprocedural pipeline only (M13.1 through M16); the "
    "intraprocedural rule/Finding/aggregation path is a separate, untouched "
    "orchestration surface.",
    "Exactly one ShellProfile and one ProcessPlatformProfile are evaluated per "
    "run, both caller-supplied with no canonical default; a project is not "
    "automatically re-evaluated under a second profile.",
    "Every declared rule in the supplied config is evaluated independently; "
    "candidates are not deduplicated or merged across rules.",
    "Resource limits are exactly the limits already enforced by each "
    "underlying stage (CFG, data flow, multi-hop, constraints, "
    "neutralization); this layer adds no additional bound of its own.",
    "Produces no project-wide security verdict: COMPLETE means every "
    "underlying stage reported COMPLETE and zero uncertain candidates "
    "remain, never that the project is safe.",
)
