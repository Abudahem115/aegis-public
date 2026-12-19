"""CLI reviewed rule registry for policy 4.1.0.

The author's review of 2026-09-15 (docs/delivery/rule-review-package-2026-09-14.md)
promoted CWE-427 sys.path, CWE-259 credential literals and CWE-457 unbound reads,
and kept CWE-772 and CWE-125 in the development policy.

The project-owner review of 2026-09-20, explicitly not independent, approved
the five remaining Top-10 rules with bounded technical conditions. Policy 4.0.0
adds CWE-330, CWE-79, CWE-22, CWE-772 and CWE-89 with those limits preserved in
their reviewed manifests. Policy 4.1.0 adds the independent review of
2026-09-20 as evidence for the same bounded definitions and versions; it does
not rewrite the earlier review or broaden the rule claims. CWE-125 remains
experimental.

The 2.0.0 registry is taken from `cli_default_rule_registry` unchanged rather than
edited, because the frozen corpus v2 review packet cites that file by digest: it
has to stay byte-identical for the frozen evidence to keep authenticating.
"""

from core_engine.exceptions import VerifierContractError
from core_engine.verifiers.rule_sdk import (
    RulePipelineKind,
    RuleRegistry,
    RuleReleaseState,
    create_rule_manifest,
    create_rule_registry,
)
from core_engine.verifiers.rules.languages.python.python_cwe_22_file_open_rule import (
    python_cwe_22_file_open_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_79_response_return_rule import (
    python_cwe_79_response_return_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_89_sql_execute_rule import (
    python_cwe_89_sql_execute_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_259_credential_rule import (
    python_cwe_259_credential_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_330_module_random_rule import (
    python_cwe_330_module_random_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_427_import_path_rule import (
    python_cwe_427_import_path_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_457_uninitialized_read_rule import (
    python_cwe_457_uninitialized_read_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_772_resource_release_rule import (
    python_cwe_772_resource_release_rule,
)

from .cli_default_rule_registry import cli_default_rule_registry
from .cli_rule_policy_lock import (
    CLI_REVIEWED_RULE_MANIFEST_LOCKS,
    CLI_REVIEWED_RULE_REGISTRY_ID,
)

_REVIEW_RECORD = "docs/delivery/rule-review-package-2026-09-14.md"
_TOP10_REVIEW_RECORD = (
    "docs/delivery/top10-remaining-rule-review-package-2026-09-15.md"
)
_TOP10_INDEPENDENT_REVIEW_RECORD = (
    "docs/delivery/top10-independent-rule-review-2026-09-20.md"
)
_UNMEASURED = "docs/benchmarks/unmeasured-four-2026-09-09.md"


def cli_reviewed_rule_registry() -> RuleRegistry:
    """Return the eleven closed reviewed rules enabled by the local CLI."""

    search_path_rule = python_cwe_427_import_path_rule()
    search_path = create_rule_manifest(
        definition=search_path_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=search_path_rule.analysis_profile_id,
        analysis_profile_version=search_path_rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=(
            "Request accessors and input() are taint sources; the sinks are "
            "sys.path.append and sys.path.extend at argument zero and "
            "sys.path.insert at argument one.",
            "Scope is those three mutations only. Rebinding sys.path, assigning "
            "into one of its indices, PYTHONPATH, importlib, site and every "
            "other influence on import resolution are outside this rule.",
            "No search-path neutralizer is modeled, and none exists to model: "
            "an entry is safe only when the program chose it.",
            "Not measured on a third-party corpus: OWASP BenchmarkPython has no "
            "category for this weakness.",
        ),
        evidence_references=(_UNMEASURED, _REVIEW_RECORD),
    )
    credential_rule = python_cwe_259_credential_rule()
    credential = create_rule_manifest(
        definition=credential_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=credential_rule.analysis_profile_id,
        analysis_profile_version=credential_rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=(
            "Detects hard-coded string literals reaching supported "
            "credential-named keyword arguments. It is not a detector of "
            "hard-coded passwords in general.",
            "Keyword-declared credentials only: a credential passed "
            "positionally, or under a keyword name outside the supported set, "
            "is not seen.",
            "No neutralizer is modeled: encoding or splitting a literal leaves "
            "the value in the source.",
            "Not measured on a third-party corpus: OWASP BenchmarkPython has no "
            "category for this weakness.",
        ),
        evidence_references=(_UNMEASURED, _REVIEW_RECORD),
    )
    binding_rule = python_cwe_457_uninitialized_read_rule()
    binding = create_rule_manifest(
        definition=binding_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=binding_rule.analysis_profile_id,
        analysis_profile_version=binding_rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=(
            "A finding is a possible UnboundLocalError: an availability or "
            "correctness defect, not the memory disclosure the same CWE "
            "describes in C.",
            "Ordinary exception transfers preserve pre-assignment bindings. "
            "Findings require a bounded simple path reaching the read without "
            "a completed binding; cyclic witnesses, contradictory repeated "
            "evaluations and unsupported try clauses remain unproven.",
            "Plain local names only. Module globals, class attributes, names "
            "introduced by globals, locals, vars, eval or exec, and del are "
            "outside the local binding model.",
            "Not measured on a third-party corpus: OWASP BenchmarkPython has no "
            "category for this weakness.",
        ),
        evidence_references=(_UNMEASURED, _REVIEW_RECORD),
    )
    path_rule = python_cwe_22_file_open_rule()
    path = create_rule_manifest(
        definition=path_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=path_rule.analysis_profile_id,
        analysis_profile_version=path_rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=(
            "Request accessors are taint sources for filesystem paths. The "
            "sinks are argument zero of `open`, `codecs.open` and "
            "`os.path.exists`, plus the declared operations on an import-backed "
            "pathlib.Path receiver resolved through bounded local stores and "
            "`/` composition. Arbitrary Path values and methods are outside "
            "this rule.",
            "No general path-containment proof or path neutralizer is modeled. "
            "A rejection guard such as `if '../' in name` leaves the candidate "
            "UNKNOWN and is not evidence of safety.",
            "Measured only as a development diagnostic on the category-matched "
            "OWASP BenchmarkPython corpus; not signed benchmark evidence.",
        ),
        evidence_references=(
            "docs/benchmarks/cwe22-path-scope-2026-09-09.md",
            "docs/benchmarks/top10-open-gaps-closed-2026-09-09.md",
            _TOP10_REVIEW_RECORD,
            _TOP10_INDEPENDENT_REVIEW_RECORD,
        ),
    )
    random_rule = python_cwe_330_module_random_rule()
    random = create_rule_manifest(
        definition=random_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=random_rule.analysis_profile_id,
        analysis_profile_version=random_rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=(
            "Module-level `random` functions are sources only when their output "
            "reaches a subscript store on a bare name bound by an import.",
            "Local mappings, attribute bases, augmented stores and every other "
            "security-sensitive use of randomness are outside this bounded "
            "rule. `secrets` and `SystemRandom` are not weak-random sources.",
            "No randomness neutralizer is modeled: applying a transform to a "
            "Mersenne Twister output cannot add entropy.",
            "Measured only as a development diagnostic on the category-matched "
            "OWASP BenchmarkPython corpus; not signed benchmark evidence.",
        ),
        evidence_references=(
            "docs/benchmarks/cwe330-weak-random-2026-09-09.md",
            _TOP10_REVIEW_RECORD,
            _TOP10_INDEPENDENT_REVIEW_RECORD,
        ),
    )
    markup_rule = python_cwe_79_response_return_rule()
    markup = create_rule_manifest(
        definition=markup_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=markup_rule.analysis_profile_id,
        analysis_profile_version=markup_rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=(
            "Request accessors are taint sources and the sink is the value "
            "returned directly by a recognized route handler.",
            "Responses produced through `make_response`, rendered templates or "
            "streamed generators are outside this sink model and remain "
            "UNKNOWN rather than being called safe.",
            "Escaping is recognized only for `html.escape`, "
            "`markupsafe.escape` and `flask.escape`, and only for HTML element "
            "text. Unquoted attributes, script bodies and project helpers are "
            "not recognized as neutralized.",
            "Measured only as a development diagnostic on the category-matched "
            "OWASP BenchmarkPython corpus; not signed benchmark evidence.",
        ),
        evidence_references=(
            "docs/benchmarks/cwe79-response-body-2026-09-09.md",
            _TOP10_REVIEW_RECORD,
            _TOP10_INDEPENDENT_REVIEW_RECORD,
        ),
    )
    resource_rule = python_cwe_772_resource_release_rule()
    resource = create_rule_manifest(
        definition=resource_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=resource_rule.analysis_profile_id,
        analysis_profile_version=resource_rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=(
            "Plain-name bindings only. A constructor result returned directly, "
            "stored directly into a container, or passed directly as an "
            "argument has no modeled binding and is not a candidate.",
            "Release means a `close` call on the same name somewhere in the "
            "acquiring function. Exception paths are not distinguished from "
            "the happy path, so this is not an all-path release proof.",
            "A bound resource returned by the acquiring function is out of "
            "scope and UNKNOWN because later lifetime is not modeled. This "
            "proves neither ownership transfer nor release.",
            "Passing an already-bound resource name to another function does "
            "not prove transfer or release and does not clear the candidate.",
            "Exercised on author-written cases and live bounded repair "
            "qualification, but not measured on an independent third-party "
            "detection corpus.",
        ),
        evidence_references=(
            _UNMEASURED,
            "docs/benchmarks/cwe772-returned-resource-scope-2026-09-15.md",
            _TOP10_REVIEW_RECORD,
            _TOP10_INDEPENDENT_REVIEW_RECORD,
        ),
    )
    sql_rule = python_cwe_89_sql_execute_rule()
    sql = create_rule_manifest(
        definition=sql_rule,
        pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
        analysis_profile_id=sql_rule.analysis_profile_id,
        analysis_profile_version=sql_rule.analysis_profile_version,
        release_state=RuleReleaseState.REVIEWED,
        limitations=(
            "Request accessors are taint sources and the sink is SQL statement "
            "text at argument zero of `execute` on a cursor identity proved "
            "from a single `.cursor()` binding.",
            "A cursor obtained another way, a rebound cursor name, arbitrary "
            "objects exposing `execute`, and SQL parsing are outside this rule.",
            "No SQL neutralizer is modeled. A parameterized query is not a "
            "candidate because request taint does not enter the statement text, "
            "not because neutralization was proved.",
            "Measured only as a development diagnostic on the category-matched "
            "OWASP BenchmarkPython corpus; not signed benchmark evidence.",
        ),
        evidence_references=(
            "docs/benchmarks/cwe89-sink-identity-2026-09-08.md",
            _TOP10_REVIEW_RECORD,
            _TOP10_INDEPENDENT_REVIEW_RECORD,
        ),
    )
    registry = create_rule_registry(
        (
            *cli_default_rule_registry().manifests.values(),
            search_path,
            credential,
            binding,
            path,
            random,
            markup,
            resource,
            sql,
        )
    )
    manifest_locks = tuple(
        (
            reference.rule_id,
            reference.rule_version,
            manifest.definition_sha256,
            manifest.manifest_id,
        )
        for reference, manifest in registry.manifests.items()
    )
    if (
        registry.registry_id != CLI_REVIEWED_RULE_REGISTRY_ID
        or manifest_locks != CLI_REVIEWED_RULE_MANIFEST_LOCKS
    ):
        raise VerifierContractError(
            "Reviewed CLI rule policy identity drifted without a policy version change.",
            f"Actual registry_id={registry.registry_id}; manifest_locks={manifest_locks!r}.",
        )
    return registry
