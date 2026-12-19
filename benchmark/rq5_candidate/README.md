# RQ5 policy-bounded development candidate

This package explores function-preserving repairs without changing the signed,
frozen engine. It is development code, not a released patcher and not frozen
benchmark evidence.

The demonstration policy is a finite test-instrument domain, not a discovered
application specification. Passing its cases does not establish that a program
intended to accept arbitrary arithmetic expressions still performs its full
function. A real repair needs independently supplied behavior requirements;
expanding an allowlist until tests pass is not evidence of general equivalence.

The candidate requires an explicit `RemediationDomainPolicy`. It never infers
which commands or expressions an application intends to support. Allowed shell
commands are bounded executable names; allowed arithmetic expressions are
exactly mapped to policy-supplied signed-64-bit integer results. An unlisted value raises
`ValueError` before reaching the dangerous operation in the declared plain-string,
unmodified-builtins execution model. This is not a general guarantee for arbitrary
objects with overloaded equality or runtime monkey-patching.

Current strategies replace only the exact sink span already owned by a
verifier finding:

- local `os.system` receives only a policy-selected constant command;
- interprocedural `subprocess.run` would receive a one-element argv sequence
  with `shell=False` and a policy-selected executable;
- `eval` is removed and replaced by a finite, policy-declared result choice.

Only the exact current rule identities and versions are eligible. The sink argument
must be a simple identifier: calls, attributes, indexing, and unpacking are refused,
so conditional selection cannot repeat their side effects. Context-bearing keywords
are refused except the explicitly modeled `subprocess.run(value, shell=True,
check=False)` form. Source-local rebinding of `int` (used for rejection), builtins
mutation through `__builtins__`, and wildcard imports also refuse proposal generation.
These lexical checks do not prove an absence of external runtime monkey-patching.

The existing patch contract permits one sink-expression substitution, so it
cannot add a trusted import or helper. That limitation is visible in the local
CWE-78 static replay: dynamic security and required behavior pass, but the
verifier retains an UNKNOWN neutralization result. A future product candidate
needs a provenance-bound multi-edit contract before an import-bearing
`shlex.quote` repair can be promoted.

The existing engine produces no finding for the RQ5 interprocedural fixture,
so this candidate correctly produces no proposal. It must not synthesize a
finding from a benchmark label. Project-wide finding integration must happen
first.

`target_module_security_assessment` separates the nominated production module
from unrelated limitations in test modules but does not rewrite overall
project completeness. It first validates the full owned patch outcome and rejects
malformed/forged evidence. It passes only when the patched module has matching
source identity, no family-coverage gap, no surviving finding, and no UNKNOWN
solver record for the target rule.
