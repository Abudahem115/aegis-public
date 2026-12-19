"""Pinned identities for the opt-in development rule policy.

Pinned for the same reason the reviewed policy is: a digest that moves without
a version moving means the policy changed and nobody said so. That the rules
here are development-grade is not a reason to leave them unpinned -- it is a
reason to be able to tell exactly which development policy produced a report.

0.2.0 adds `AEGIS.PYTHON.CWE-78.OS-SYSTEM.REQUEST` and drops the reviewed
`AEGIS.PYTHON.CWE-78.OS-SYSTEM` it supersedes, for the same superset-of-sources
reason the CWE-94 pair was resolved that way at 0.1.0.

0.3.0 adds `AEGIS.PYTHON.CWE-78.SUBPROCESS-SHELL`. It supersedes nothing: the
reviewed interprocedural shell rule names the same five APIs but answers a
different question, following taint across a call boundary rather than within
one function, so both are selected and neither can report the other's flows.

0.5.0 adds `AEGIS.PYTHON.CWE-89.CURSOR-EXECUTE`, the first family outside
CWE-78 and CWE-94 and the first whose sink is a method on a value rather than
an imported name.

0.6.0 adds `AEGIS.PYTHON.CWE-22.FILE-OPEN`, the fourth family and the
first whose safe corpus shape is a rejection guard rather than an absent
flow. It is selected without superseding anything: no other rule names a
filesystem path as a sink.

0.7.0 adds `AEGIS.PYTHON.CWE-330.MODULE-RANDOM-STORE`, the fifth family
and the first whose source is the program's own call rather than attacker
input, and whose sink is not a call at all.

0.8.0 adds `AEGIS.PYTHON.CWE-79.RESPONSE-RETURN`, the sixth family and
the second whose slice can clear a candidate rather than only refuse one:
escaping for element text is a real operation with a real name.

0.9.0 adds `AEGIS.PYTHON.CWE-427.SYS-PATH`, the seventh family and the
first whose evaluation set is author-constructed: OWASP BenchmarkPython
has no category for an uncontrolled search path, so the rule ships with a
measurement that says where its ground truth came from.

0.10.0 adds `AEGIS.PYTHON.CWE-259.HARDCODED-CREDENTIAL`, the eighth
family and the only one whose *source* is resolved rather than declared:
a constant in the source text has no call to name.

0.15.0 corrects a claim, not a rule. Five manifests said their families were
measured on an adjudicated set. Nobody adjudicated it: the cases were written
and labelled by the side that built the rules, and the engine ran on them
before any human review. No public Python benchmark covers those families
with both flawed and non-flawed samples, so they are exercised, not measured.

0.14.0 adds `AEGIS.PYTHON.CWE-125.SEQUENCE-INDEX`, which is here to make a
point rather than to complete a ranking: CWE-125 is an out-of-bounds read,
and a memory-safe language cannot produce one. What it can produce is a
read that names no element, and the claim moves with the language -- a
crash, not a disclosure.

0.13.0 closes three gaps the tenth family's own record had declared open.
An exception transfer no longer commits the bindings of the statement it
left, so a name assigned in a `try` and read after it is reported. A
CWE-457 witness is now a path that reaches the read *without* binding the
name, which is the property the finding claims, and that also answers the
empty-loop case the acyclic enumeration used to lose. And `CWE-22` grows
`<pathlib-path>` sinks, so a path composed with `/` and read through the
object is a sink like `open` is.

0.12.0 adds `AEGIS.PYTHON.CWE-457.UNINITIALIZED-READ`, the tenth family
and the last of the ranking. It is the only one whose weakness is an
absence, so the flow it records is about what is present -- a binding a
branch can skip -- and the reaching-definitions solution decides it.

0.11.0 adds `AEGIS.PYTHON.CWE-772.RESOURCE-RELEASE`, the ninth family and
the only one whose question is about time rather than about a value: a
handle is correct when it is created and a defect only if it is never
released.

0.17.0 moves `AEGIS.PYTHON.CWE-772.RESOURCE-RELEASE` to 1.1.0-dev: a resource
the acquiring function returns is out of scope rather than a finding, as the
2026-09-15 review required before CWE-772 is reviewed again.

0.18.0 corrects that resource-lifetime description before re-review. Returning
a bound name leaves its later lifetime outside the intraprocedural model; it
does not prove that ownership transferred. Passing an already-bound name to a
helper likewise proves neither transfer nor release.

0.19.0 takes CWE-330, CWE-79, CWE-22, CWE-772 and CWE-89 from reviewed policy
4.0.0 after the project-owner review of 2026-09-20 approved their bounded
claims with conditions. The registry now adds only the two request-source
rules, subprocess-shell and CWE-125 as experimental rules.

0.20.0 follows reviewed policy 4.1.0, which binds the separate independent
review of those five rules into their manifest evidence. The experimental
definitions and the selected verification config are unchanged; the registry
identity moves because it contains the reviewed manifests.

0.16.0 takes `AEGIS.PYTHON.CWE-427.SYS-PATH@1.0.0`,
`AEGIS.PYTHON.CWE-259.HARDCODED-CREDENTIAL@1.0.0` and
`AEGIS.PYTHON.CWE-457.UNINITIALIZED-READ@1.1.0` from the reviewed registry,
where the 2026-09-15 review moved them; they are no longer registered here as
experimental. CWE-772 and CWE-125 stay experimental on that same review.

0.4.0 declares `keys` on all five request accessors as a source, which moves
every profile that reads the shared accessor tuple: CWE-78 os.system to 0.2.0,
CWE-78 subprocess-shell to 0.2.0, CWE-94 eval/exec to 0.3.0. Two source sets
must never share one profile identity, so a change to the tuple is a change to
each of them.
"""

from typing import Final

CLI_DEVELOPMENT_RULE_POLICY_ID: Final[str] = (
    "aegis.local.python-security-policy.development"
)
CLI_DEVELOPMENT_RULE_POLICY_VERSION: Final[str] = "0.20.0"
CLI_DEVELOPMENT_RULE_POLICY_REGISTRY_ID: Final[str] = "ab442528aa7de6f398e0df6aeb4c81d12db36f9a8af3940ca33246347b40a8bb"
CLI_DEVELOPMENT_RULE_POLICY_CONFIG_ID: Final[str] = "412f7d63debe6d8b0d1449d2eb8f4b1d669d3c1fcedc5d0acbc87d41694a01e2"
