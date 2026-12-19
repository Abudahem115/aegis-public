# Development code-control evidence

This package turns source-replayed project paths into a narrow syntax-domain
witness for the experimental cross-file CWE-94 bridge. It does not itself emit
a Finding, approve a patch, or make a project-wide security claim.

The Python builder consumes immutable snapshot/module pairs, project taint
tracking, source/builtin identity evidence, requested taint policies and solver
limits. Each upstream assessment produces exactly one ordered
`CodeControlAssessment`; UNSAT and UNKNOWN records are retained rather than
discarded. An empty inventory never means SAFE.

The modeled statuses are deliberately small:

- `TRACE_UNREACHABLE`: the complete recorded prefix is contradictory. This
  excludes only that trace.
- `UNKNOWN`: the path, builtin identity, execution context or source domain is
  outside the encoded profile.
- `SYNTAX_WITNESS`: a bounded harmless Python call expression satisfies every
  recorded prefix predicate under the default eval/exec operand context.

The witness is parsed but never executed. Positive literal restrictions,
additional eval/exec namespace operands, unsupported prefixes and native solver
UNKNOWN remain inconclusive. Validation reconstructs the paths and assessments
from the supplied source snapshots; rehashing an omission or changed witness
does not make it valid.

The package is language-neutral. Tree-sitter access stays private to the Python
adapter and no native `Tree` or `Node` escapes the analysis call. The dedicated
tests use synthetic projects only and do not read or execute benchmark samples.

The next layer, `project_code_violation`, asks a separate policy question over
this evidence. It must not reuse path SAT as a violation decision.
