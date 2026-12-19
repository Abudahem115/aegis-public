# Development conditional code-policy verification

This package is the final development-only bridge from source-replayed project
tracking to a conditional CWE-94 Finding. Its explicit policy is:

> Externally controlled call syntax supplied to builtin `eval` or `exec`
> operand zero is disallowed.

The Python builder reconstructs code-control evidence, creates a distinct
violation constraint for every upstream assessment, and retains every SAT,
UNSAT and UNKNOWN decision. Only a fresh SAT for an owned syntax-witness
constraint creates `ProjectCodeFinding`. A path-feasibility SAT alone never
does. UNSAT excludes only the encoded trace; UNKNOWN and an empty inventory do
not establish safety.

`ProjectCodeVerificationResult` keeps the policy, complete source-control
evidence, all decision records, conditional findings, assumptions, limitations
and deterministic identities. Its completeness remains `PARTIAL` because this
bounded profile is not exhaustive over Python runtime behavior or the whole
project.

Validation replays the source-bound tracking, identity, path and control layers,
rebuilds each violation constraint, reruns the solver conservatively and compares
the exact result. Rehashed omissions, reordered records, altered contexts,
solver metadata changes and PARTIAL-to-COMPLETE upgrades are rejected.

A SAT finding means only that the modeled trace admits a value forbidden by the
declared experimental policy. It is not proof of exploitability, malicious
effect, runtime invocation, full CWE-family coverage, patch safety, behavioral
equivalence or project insecurity. Publication requires a separate reviewed
rule, CLI/release contract, signed candidate and measurement cycle.

Dedicated tests use independently authored synthetic projects. No benchmark
corpus, human adjudication, frozen result or signed engine is modified or scored
by this package.
