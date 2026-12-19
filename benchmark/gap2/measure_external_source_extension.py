"""Measure the request-source increment against the real OWASP corpus.

This is the experiment the external-dataset feasibility correction named and
declined to guess at: an actual extended-source variant run against the 73
externally sourced samples, rather than a figure asserted from topology.

**This is a development diagnostic and produces no benchmark evidence.** It
deliberately runs the engine outside `verify_engine_identity`, because the
whole point is to measure an engine that is *not* the frozen candidate. Every
record it emits carries `evidence_class: development_diagnostic` so that a
number lifted out of this output cannot be mistaken for a scored result. It
writes nothing, re-scores nothing, and reclassifies no frozen sample.

The corpus is not vendored into this repository, so `dataset_root` must point
at a checkout of OWASP BenchmarkPython at the commit pinned in
`docs/benchmarks/rq3-owasp-out-of-scope-manifest.json`. Nothing here checks
that pin; the manifest is the authority on which commit the frozen
adjudication describes.

The number that matters is `converted`: samples the frozen rule reports
nothing on and the extended rule reports a finding on. It is reported split by
the upstream vulnerability label, because a conversion on an upstream-safe
sample is a candidate false positive, not progress.
"""

import csv
import hashlib
from pathlib import Path
from typing import Any

from core_engine.parsers import LanguageId, create_project_module
from core_engine.validation import FileSnapshot
from core_engine.verifiers.languages.python.python_project_verifier import (
    PythonProjectVerifier,
)
from core_engine.verifiers.neutralization import ShellProfile
from core_engine.verifiers.process_execution import ProcessPlatformProfile
from core_engine.verifiers.rule_sdk import (
    RulePipelineKind,
    RuleReference,
    RuleReleaseState,
    build_python_project_verification_config_from_rule_registry,
    create_rule_manifest,
    create_rule_registry,
)
from core_engine.verifiers.rules import TaintRuleDefinition
from core_engine.verifiers.rules.languages.python.python_cwe_22_file_open_rule import (
    python_cwe_22_file_open_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_78_os_system_request_rule import (
    python_cwe_78_os_system_request_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_78_os_system_rule import (
    python_cwe_78_os_system_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_78_subprocess_shell_rule import (
    python_cwe_78_subprocess_shell_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_79_response_return_rule import (
    python_cwe_79_response_return_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_89_sql_execute_rule import (
    python_cwe_89_sql_execute_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_request_rule import (
    python_cwe_94_eval_exec_request_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_94_eval_exec_rule import (
    python_cwe_94_eval_exec_rule,
)
from core_engine.verifiers.rules.languages.python.python_cwe_330_module_random_rule import (
    python_cwe_330_module_random_rule,
)
from local.cli.create_default_language_registry import create_default_language_registry

EVIDENCE_CLASS = "development_diagnostic"
RELEVANT_CATEGORIES = frozenset(
    {"cmdi", "codeinj", "pathtraver", "sqli", "weakrand", "xss"}
)


def _config_for(*rules: TaintRuleDefinition) -> Any:
    manifests = tuple(
        create_rule_manifest(
            definition=rule,
            pipeline_kind=RulePipelineKind.INTRAPROCEDURAL_TAINT,
            analysis_profile_id=rule.analysis_profile_id,
            analysis_profile_version=rule.analysis_profile_version,
            release_state=RuleReleaseState.REVIEWED,
            limitations=("development diagnostic; not the frozen candidate",),
            evidence_references=(
                "benchmark/gap2/measure_external_source_extension.py",
            ),
        )
        for rule in rules
    )
    return build_python_project_verification_config_from_rule_registry(
        registry=create_rule_registry(manifests),
        selected_rules=tuple(
            RuleReference(rule.rule_id, rule.rule_version) for rule in rules
        ),
        shell_profile=ShellProfile.POSIX_SH,
        process_platform_profile=ProcessPlatformProfile.POSIX,
        allow_experimental=False,
    )


def _scan(config: Any, path: Path, payload: bytes) -> dict[str, Any]:
    text = payload.decode("utf-8", errors="replace")
    snapshot = FileSnapshot(
        path=path.name,
        content=payload,
        size_bytes=len(payload),
        non_empty_line_count=len([n for n in text.split("\n") if n.strip()]),
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    module = create_project_module(
        snapshot, path.name, LanguageId.PYTHON, create_default_language_registry()
    )
    result = PythonProjectVerifier(config).analyze(((snapshot, module),))
    inner = result.verification_result
    return {
        "findings": 0 if inner is None else len(inner.findings),
        "completeness": result.completeness.value,
        "limitation_reason_codes": sorted(
            {item.reason_code for item in result.limitations}
        ),
    }


def measure_external_source_extension(dataset_root: Path) -> dict[str, Any]:
    """Return the frozen-versus-extended comparison over the OWASP cases.

    `dataset_root` is a BenchmarkPython checkout containing
    `expectedresults-0.1.csv` and `testcode/`.
    """

    # Both families, not just CWE-94. Measuring only eval/exec made the 13
    # cmdi samples look like source-extension misses when no CWE-78 rule had
    # been run against them at all.
    frozen_config = _config_for(
        python_cwe_78_os_system_rule(), python_cwe_94_eval_exec_rule()
    )
    extended_config = _config_for(
        python_cwe_22_file_open_rule(),
        python_cwe_330_module_random_rule(),
        python_cwe_78_os_system_request_rule(),
        python_cwe_78_subprocess_shell_rule(),
        python_cwe_79_response_return_rule(),
        python_cwe_89_sql_execute_rule(),
        python_cwe_94_eval_exec_request_rule(),
    )
    with open(dataset_root / "expectedresults-0.1.csv", encoding="utf-8") as handle:
        records = list(csv.reader(handle))[1:]

    samples: list[dict[str, Any]] = []
    for record in records:
        name, category, real, cwe = (value.strip() for value in record[:4])
        if category not in RELEVANT_CATEGORIES:
            continue
        payload = (dataset_root / "testcode" / f"{name}.py").read_bytes()
        frozen = _scan(frozen_config, Path(f"{name}.py"), payload)
        extended = _scan(extended_config, Path(f"{name}.py"), payload)
        samples.append(
            {
                "evidence_class": EVIDENCE_CLASS,
                "sample_id": f"AEGIS-RQ3-OWASP-{name}",
                "cwe_id": f"CWE-{cwe}",
                "upstream_category": category,
                "upstream_expected_vulnerable": real == "true",
                "source_sha256": hashlib.sha256(payload).hexdigest(),
                "frozen": frozen,
                "extended": extended,
                "converted": frozen["findings"] == 0 and extended["findings"] > 0,
            }
        )

    converted = [sample for sample in samples if sample["converted"]]
    regressed = [
        sample
        for sample in samples
        if sample["frozen"]["findings"] > 0 and sample["extended"]["findings"] == 0
    ]
    return {
        "evidence_class": EVIDENCE_CLASS,
        "dataset_root": str(dataset_root),
        "samples_examined": len(samples),
        "frozen_detections": sum(
            1 for sample in samples if sample["frozen"]["findings"] > 0
        ),
        "extended_detections": sum(
            1 for sample in samples if sample["extended"]["findings"] > 0
        ),
        "converted": len(converted),
        "converted_on_upstream_vulnerable": sum(
            1 for sample in converted if sample["upstream_expected_vulnerable"]
        ),
        "converted_on_upstream_safe": sum(
            1 for sample in converted if not sample["upstream_expected_vulnerable"]
        ),
        "lost_relative_to_frozen": len(regressed),
        "samples": samples,
    }
