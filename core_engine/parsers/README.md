# Parsers

`core_engine/parsers` is the closed boundary between validated source bytes and
the later analysis stages. It parses immutable `FileSnapshot` values, produces
deterministic language-neutral IR, assigns stable project-module identities,
and builds a conservative call graph. The framework is language-general;
Python is the first registered implementation.

## Status

The directory is complete for its defined responsibility. “Complete” here
means that every parser output is immutable and provenance-bound, every
supported Python source form below has explicit scope behavior, and uncertain
call targets remain typed unresolved facts. It does not mean that runtime
dispatch, CFG, taint, type inference, or value flow belong in this directory.

Current contract versions:

- IR schema: `0.8.0`
- Tree-sitter runtime: `0.25.2`
- Python grammar: `0.25.0`
- required grammar ABI: `15`
- Python semantic profile: CPython `3.12`
- source profile: UTF-8, with or without UTF-8 BOM

The runtime pin is deliberate. `tree-sitter==0.26.0` passed the small unit
cases but produced reproducible native access violations on the real project
workload on both Windows and Linux. Because a native crash bypasses typed
fail-closed errors, the supported runtime remains `0.25.2` until a replacement
version passes the full-project stress path. ABI equality alone is necessary
but not sufficient for promotion.

## End-to-end flow

```text
Validated FileSnapshot(s)
        |
        | snapshot bytes + explicit import-root-relative path + LanguageId
        v
+----------------------- language-neutral ------------------------+
| LanguageRegistry -> LanguagePlugin                               |
|        | parse(snapshot)                                         |
|        | module_id(relative_path)                                |
|        | link(ProjectModule...)                                  |
+--------+---------------------------------------------------------+
         |
         v
+------------------------- Python plugin --------------------------+
| encoding/profile check                                           |
| linear token/line/nesting/postfix complexity gates               |
| pinned runtime + grammar + ABI verification                      |
| Tree-sitter CST parse; syntax errors fail closed                 |
| CPython 3.12 compile-only semantic syntax validation             |
| imports + definitions + calls + bindings + anonymous scopes      |
+--------+---------------------------------------------------------+
         |
         v
common IR contract validation (types, spans, owners, ordering)
         |
         v
ParsedModule (frozen, slotted, SHA-256/provenance bound)
         |
         | module identity derived from explicit relative path
         v
ProjectModule(s)
         |
         | general link_project_modules() -> selected plugin.link()
         v
CallGraph (resolved edges + reasoned unresolved edges)
```

The general orchestrators never import Python or branch on Python syntax.
Language-specific parsing, identity rules, queries, and linking stay below
`languages/<language>`.

## Directory map

```text
parsers/
|-- contracts/       LanguagePlugin and immutable capability contract
|-- foundation/      LanguageId and byte-oriented SourceSpan
|-- ir/              normalized immutable parser facts
|-- linking/         project, CallGraph, and graph-validation contracts
|-- registry/        explicit immutable plugin registration/selection
|-- languages/
|   `-- python/      Python grammar, extractors, identity rules, and linker
|       `-- linking/ Python import/scope/call resolution
|-- parse_file_snapshot.py
|-- create_project_module.py
|-- parse_project_sources.py
|-- link_project_modules.py
`-- limits.py
```

Every production function lives in its own file. The architecture test rejects
multiple module-level functions, nested functions, and lambdas in production
modules.

## Public contract

Every plugin declares a stable `LanguageId`, immutable
`LanguageCapabilities`, and three operations:

```text
parse(FileSnapshot)                    -> ParsedModule
module_id(import_root_relative_path)   -> str
link(tuple[ProjectModule, ...])        -> CallGraph
```

Registration is explicit. The registry rejects malformed capabilities,
duplicate language IDs, and plugins missing any operation. There is no language
guessing, entry-point scan, fallback plugin, or import-time discovery.
Registry mappings are defensively copied and read-only. Because plugin objects
can still be mutable, their identity and capabilities are revalidated whenever
selected. A plugin is executable in-process code and must come from trusted
composition; registry validation is contract validation, not a plugin sandbox.

`ProjectSource` contains exactly the caller-owned project inputs:

- the already validated immutable snapshot;
- a path relative to an explicit import root;
- the selected language ID.

`parse_project_sources()` converts these values to `ProjectModule` values.
`link_project_modules()` selects the registered linker, rejects mixed-language
inputs, checks capability support, and verifies the returned graph provenance.
Both operations enforce configurable project count/actual-byte ceilings;
defaults are 20,000 sources and 512 MiB. Every plugin also declares a positive
per-source byte ceiling.

## Normalized IR

`ParsedModule` records:

- validated path and upstream content SHA-256;
- language, encoding, schema, parser, grammar, version, and ABI provenance;
- the full module byte span;
- imports, named definitions, calls, symbol bindings, anonymous scopes, and
  top-level symbol summaries.

Every `CallReference` also records `execution_kind`: normal runtime evaluation,
a postponed annotation, or a lazy type expression. Syntactic calls are retained
for provenance even when Python does not evaluate them eagerly.

All IR dataclasses are frozen and slotted. Source coordinates are zero-based,
byte-oriented, and end-exclusive. Definition IDs and anonymous-scope IDs are
deterministic but file-local; cross-file definition identity is always
`(module_id, definition_id)`.

The common IR deliberately contains only facts needed across languages.
Python-only syntax is interpreted inside the Python plugin rather than adding
decorator-, descriptor-, or Python-AST fields to common nodes.

## Python source facts

The Python plugin uses four small purpose-built Tree-sitter queries rather than
a general query engine:

- imports: direct, aliased, from, relative, wildcard, `__future__`, and imports
  inside nested scopes;
- definitions: sync/async functions and classes, including nesting, qualified
  names, and structural parents;
- calls: complete call/target spans plus identifier/attribute target segments
  when statically readable;
- bindings: parameters, type parameters, assignment/destructuring targets,
  augmented writes, loops, comprehensions, walrus expressions, `with` and
  `except` aliases, `del`, match captures, type aliases, `global`, `nonlocal`,
  and dynamic namespace hazards.

Structural or compile-time semantic syntax errors, query/grammar mismatch,
runtime-version mismatch, grammar ABI
mismatch, and invalid source encoding raise typed parser errors. Partial trees
are never returned as successful IR.

## Scope ownership

Every import, call, and binding owns one explicit scope:

- `MODULE`: module execution scope;
- `DEFINITION`: one named function or class body;
- `ANONYMOUS`: one stable lambda or comprehension scope;
- `DEFERRED`: reserved for defensive compatibility with unknown future IR; the
  current Python extractor does not emit it.

Anonymous scopes are first-class IR facts with deterministic IDs, kinds,
parents, and spans. Lambda parameters and comprehension targets belong to their
anonymous scopes. Python evaluation exceptions are modeled:

- function defaults, decorators, annotations, and class base expressions are
  owned by the enclosing execution scope, not the definition being created;
- the first comprehension iterable is evaluated in the enclosing scope;
- later comprehension clauses and the produced expression use the
  comprehension scope;
- a walrus target escapes containing comprehensions to the nearest enclosing
  function/module, but never crosses an intervening lambda/function/class;
- class namespaces are not treated as lexical parents of methods, lambdas, or
  comprehensions.

`global` redirects lookup to module scope. `nonlocal` redirects lookup through
enclosing non-module scopes; a missing valid owner produces
`INVALID_SCOPE_DIRECTIVE`. PEP 695 function/class type parameters are bound to
their declaring definition. Type-alias names and generic parameters are
captured conservatively so they cannot cause a false import link.

Direct `exec`, `eval`, `globals`, `locals`, and `vars` calls, explicit
assignments of these builtins, legacy `exec` statements, and direct calls
through `builtins` import aliases emit a `DYNAMIC_NAMESPACE` hazard. Any
affected lookup stays unresolved with
`DYNAMIC_NAMESPACE_UNRESOLVED`; the linker never assumes the namespace was
unchanged.

This recognition is intentionally bounded syntax, not general value flow.
Arbitrary propagation through containers, return values, or dynamic `getattr`
remains downstream uncertainty and must never be upgraded to a resolved runtime
claim.

## Python module identity

Python module IDs are derived automatically from the explicit
import-root-relative path:

```text
app.py             -> app
pkg/service.py     -> pkg.service
pkg/__init__.py    -> pkg
pkg/__init__.PY    -> pkg
```

Absolute paths, drives, UNC/rooted paths, empty/`.`/`..` segments, non-`.py`
files, Python keywords, invalid identifiers, and root-level `__init__.py` are
rejected. Link inputs also reject exact duplicates and case-folded collisions,
making identities portable across case-sensitive and case-insensitive project
filesystems. Python identifiers are normalized with NFKC consistently in
paths and source facts, matching Python's identifier rules. Namespace packages
work naturally because no physical
`__init__.py` is required for intermediate path segments.

The parser does not guess the import root from an arbitrary absolute path. The
caller must choose it explicitly and pass a relative path; this prevents hidden
environment-dependent identities.

## Conservative linking

The Python linker canonicalizes modules, validates all definition/scope graphs,
and resolves only one unique target supported by current facts:

- a visible same-module named definition;
- a top-level definition imported with `from ... import ...`;
- a top-level definition reached through an imported module alias;
- absolute or valid package-relative imports among supplied project modules.

Nearest lexical bindings combine definitions, imports, and symbol facts.
Parameters and runtime writes block unsafe import/definition guesses. Anonymous
callers retain `caller_scope_id`; named callers retain
`caller_definition_id`.

The linker builds one immutable lookup index per module before resolving calls.
It therefore avoids rescanning every import, definition, and binding for every
call. The language-neutral graph validator then requires exactly one edge
referencing the exact IR object for every parsed call; omitted, duplicated,
foreign, malformed, or provenance-inconsistent edges fail closed.

Every call produces an edge. Unresolved edges keep their source fact and one
typed reason, including dynamic target syntax, unknown/value/dynamic bindings,
wildcard imports, external modules, invalid relative imports, missing project
definitions, unsupported target shapes, ambiguity, or invalid directives.
Nothing is silently dropped.

`RESOLVED` means “one unique definition under these static parser facts.” It is
not a claim about execution order, reachability, eager evaluation, or Python
runtime dispatch. Consumers must inspect `execution_kind` before treating an
edge as an eager runtime event.

## Resource limits

Before Tree-sitter, Python source passes a linear `tokenize` preflight with hard
ceilings designed to reject parser-amplifying shapes:

| Control | Default |
|---|---:|
| Source snapshot | 2 MiB |
| Physical line | 65,536 bytes |
| Tokens | 200,000 |
| Delimiter nesting | 128 levels |
| Indentation nesting | 100 levels |
| Dotted target | 64 segments and 256 bytes |
| Postfix operations in one statement | 64 |
| Project sources | 20,000 |
| Project snapshot bytes | 512 MiB |

Exceeding a Python syntax-complexity ceiling raises
`ParserResourceLimitError` before native parsing. These gates address known
input-amplification forms and bound retained project bytes; they are not a hard
wall-clock or process-memory quota. Production analysis of hostile repositories
must still run in a read-only process/container with external CPU, memory, and
deadline controls.

## Security and determinism rules

1. Parse `FileSnapshot.content`; never reopen `FileSnapshot.path`.
2. Never execute source, imports, decorators, hooks, builds, or dependencies.
3. Accept only valid UTF-8 bytes, with optional UTF-8 BOM. Non-UTF-8 encoding
   cookies fail closed so snapshot byte spans remain authoritative.
4. Verify exact parser package, grammar semantic version, and ABI before use.
5. Use the pinned CPython 3.12 compiler to reject semantic syntax errors;
   discard the code object and never execute it or the source.
6. Reject syntax errors and inconsistent project IR instead of returning a
   partial result.
7. Preserve immutable outputs and deterministic source/module ordering.
8. Keep queries small, pinned, language-specific, and covered by conformance
   tests.
9. Never infer a dynamic call target or discard an unresolved call.
10. Validate direct `FileSnapshot` construction and every plugin-produced
    common IR field, span, owner, ordering, provenance value, and top-level
    summary before accepting it.
11. Convert unexpected plugin parse/link/identity failures into typed boundary
    errors; never return partial IR or a partial graph.

## Boundary with later stages

The following are intentionally downstream responsibilities, not unfinished
parser work:

- value propagation and constant/data-flow analysis;
- receiver types, descriptors, inheritance, monkey-patching, and runtime
  dispatch;
- external dependency indexing and cross-language linking;
- CFG construction, path enumeration, taint, Z3 constraints, and remediation;
- caching and incremental project analysis.

These stages consume the immutable facts and explicit uncertainty produced
here. They should not make the parser execute code or expand the common IR into
a language-specific runtime model.

## Future evolution

The current parser contract is closed, but it is intentionally designed to
support these future improvements without replacing the existing pipeline:

- add JavaScript/TypeScript, Java, Go, Rust, and other languages as explicit
  plugins implementing the same `parse`, `module_id`, and `link` operations;
- add separately pinned Python-version profiles when support beyond Python
  3.12 is required, with independent grammar, semantic, and conformance tests;
- extend language-specific facts through bounded extension contracts without
  placing every language feature in the common IR;
- add framework-aware facts only after the underlying imports, definitions,
  calls, scopes, and bindings remain valid without that framework;
- add external-dependency indexes and cross-language bridge resolution behind
  explicit linker contracts while preserving typed unresolved results;
- add content-hash caching and incremental parsing without weakening snapshot
  provenance, deterministic ordering, or immutable outputs;
- add hard worker-process CPU/memory/deadline enforcement and larger
  real-project conformance corpora before increasing limits or framework
  coverage;
- evolve the IR through explicit schema versions and migrations rather than
  silently changing the meaning of existing fields.

These are extension goals, not missing acceptance criteria for the current
Python parser. Automatic language guessing, unrestricted plugin discovery, and
a general query engine remain deliberately excluded unless future repeated use
cases justify a new reviewed contract.

## Adding another language

To add a language without modifying the general pipeline:

1. add its stable `LanguageId`;
2. implement one plugin below `languages/<language>`;
3. declare validated capabilities and source suffixes;
4. implement parsing from snapshot bytes, safe relative-path module identity,
   and conservative linking;
5. return only the common immutable IR/linking contracts;
6. add grammar/version/ABI checks where the parser runtime requires them;
7. add conformance tests for malformed syntax, encoding, determinism, module
   identity, scopes, unresolved reasons, and end-to-end registry selection;
8. register the plugin explicitly at composition time.

No general query engine, plugin auto-discovery mechanism, or Python branch is
required.

## Verification

The closure suite covers registry conformance and post-registration mutation,
immutable capabilities, forged snapshot/IR rejection, parser resource gates,
parser provenance, byte spans, UTF-8/BOM handling, grammar/ABI checks, all
current queries, named and anonymous ownership, first-iterable and walrus
rules, `global`/`nonlocal`, PEP 695 bindings and lazy evaluation, dynamic
namespace hazards, safe module identity, case/NFKC collisions, exact graph
completeness, indexed multi-file linking, and the complete on-disk
`discovery -> FileSnapshot -> ParsedModule -> CallGraph` path. It also enforces
the one-production-function-per-file rule.

The 2026-08-06 closure run executed 94 tests on Linux with no skips. Native
Windows discovered the same 94 tests (90 passed; 4 symlink/FIFO cases skipped
because that host does not grant the required filesystem privileges).

The same Linux run then mounted the real project read-only and executed the
complete public path twice. It filtered 414 Python candidates below excluded
directories, validated and parsed 153 project files, extracted 875 imports,
297 definitions, 2,082 calls, 1,647 bindings, and produced 2,082 explicit
call-graph edges. Both executions produced the identical SHA-256 pipeline
digest. The dated report, JSON manifest, test log, SVG, and presentation PNG
are under `docs/evidence/`.
