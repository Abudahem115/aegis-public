"""M21 fail-closed coverage accounting for Python CWE-78/CWE-94 families."""

import hashlib
import unittest
from dataclasses import replace
from typing import cast

from core_engine.exceptions import VerifierContractError
from core_engine.parsers import (
    LanguageId,
    ProjectModule,
    SourceSpan,
    create_language_registry,
    create_project_module,
)
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from core_engine.verifiers.family_coverage import (
    FamilyCoverageEvidence,
    FamilyCoverageSupport,
    python_312_family_coverage_profile,
    python_family_coverage_profile_contract_error,
    python_family_coverage_result_contract_error,
    validate_python_family_coverage_result,
)
from core_engine.verifiers.languages.python.analyze_python_family_coverage import (
    analyze_python_family_coverage,
)

PYTHON_REGISTRY = create_language_registry((PythonLanguagePlugin(),))


def _module(module_id: str, source: str) -> ProjectModule:
    content = source.encode()
    snapshot = FileSnapshot(
        path=f"C:\\validated\\{module_id}.py",
        content=content,
        size_bytes=len(content),
        non_empty_line_count=sum(bool(line.strip()) for line in content.splitlines()),
        sha256=hashlib.sha256(content).hexdigest(),
    )
    return create_project_module(
        snapshot,
        f"{module_id}.py",
        LanguageId.PYTHON,
        PYTHON_REGISTRY,
    )


class PythonFamilyCoverageProfileTests(unittest.TestCase):
    def test_profile_is_versioned_unique_and_contract_valid(self) -> None:
        profile = python_312_family_coverage_profile()
        self.assertIsNone(python_family_coverage_profile_contract_error(profile))
        self.assertEqual(profile.python_version, "3.12")
        self.assertEqual(
            profile.cwe_ids,
            (
                "CWE-125",
                "CWE-22",
                "CWE-259",
                "CWE-330",
                "CWE-427",
                "CWE-457",
                "CWE-772",
                "CWE-78",
                "CWE-79",
                "CWE-89",
                "CWE-94",
            ),
        )
        self.assertTrue(
            any(
                surface.target_path == ("os", "system")
                and surface.support is FamilyCoverageSupport.PRECISE_RULE
                for surface in profile.surfaces
            )
        )
        self.assertTrue(
            any(
                surface.target_path == ("ctypes", "CDLL")
                and surface.support is FamilyCoverageSupport.CONSERVATIVE_BOUNDARY
                for surface in profile.surfaces
            )
        )

    def test_tampered_profile_scope_is_rejected(self) -> None:
        profile = python_312_family_coverage_profile()
        self.assertIsNotNone(
            python_family_coverage_profile_contract_error(
                replace(profile, python_version="3.13")
            )
        )
        malformed_surface = replace(
            profile.surfaces[0],
            target_path=cast(tuple[str, ...], 7),
        )
        self.assertIsNotNone(
            python_family_coverage_profile_contract_error(
                replace(
                    profile,
                    surfaces=(malformed_surface, *profile.surfaces[1:]),
                )
            )
        )
        self.assertIsNotNone(
            python_family_coverage_profile_contract_error(
                replace(
                    profile,
                    limitations=(
                        *profile.limitations[:-1],
                        "Mutated semantics under an unchanged profile version.",
                    ),
                )
            )
        )


class PythonFamilyCoverageAnalyzerTests(unittest.TestCase):
    def test_clean_static_stdlib_call_has_no_family_gap(self) -> None:
        module = _module("app", "import pathlib\ndef run():\n    pathlib.Path('x')\n")
        result = analyze_python_family_coverage(
            module, frozenset({"app"}), frozenset({"CWE-78", "CWE-94"}), ()
        )
        self.assertEqual(result.gaps, ())

    def test_precise_surface_requires_exact_solver_evidence(self) -> None:
        module = _module(
            "app", "import os\ndef run():\n    os.system(input())\n"
        )
        uncovered = analyze_python_family_coverage(
            module, frozenset({"app"}), frozenset({"CWE-78"}), ()
        )
        self.assertEqual(
            {gap.reason_code for gap in uncovered.gaps},
            {"modeled_surface_without_conclusive_evaluation"},
        )
        call = next(
            call
            for call in module.parsed_module.calls
            if call.target_path == ("os", "system")
        )
        covered = analyze_python_family_coverage(
            module,
            frozenset({"app"}),
            frozenset({"CWE-78"}),
            (
                FamilyCoverageEvidence(
                    cwe_id="CWE-78",
                    module_id="app",
                    span=call.span,
                    target_path=("os", "system"),
                ),
            ),
        )
        self.assertEqual(covered.gaps, ())

    def test_import_alias_is_canonicalized_but_not_silently_claimed(self) -> None:
        module = _module(
            "app",
            "import os as operating\ndef run():\n    operating.system(input())\n",
        )
        result = analyze_python_family_coverage(
            module, frozenset({"app"}), frozenset({"CWE-78"}), ()
        )
        self.assertEqual(result.gaps[0].sample_target_path, ("os", "system"))
        self.assertEqual(
            result.gaps[0].reason_code,
            "modeled_surface_without_conclusive_evaluation",
        )

    def test_catalog_boundary_module_scope_and_dynamic_dispatch_are_named(self) -> None:
        module = _module(
            "app",
            "import os\nos.popen(input())\neval(input())\n"
            "def run(callback):\n    callback(input())\n",
        )
        result = analyze_python_family_coverage(
            module, frozenset({"app"}), frozenset({"CWE-78", "CWE-94"}), ()
        )
        reasons = {(gap.cwe_id, gap.reason_code) for gap in result.gaps}
        self.assertIn(("CWE-78", "non_function_scope_not_modeled"), reasons)
        self.assertIn(("CWE-94", "non_function_scope_not_modeled"), reasons)
        self.assertIn(
            ("CWE-78", "dynamic_or_unresolved_call_boundary"), reasons
        )
        self.assertIn(
            ("CWE-94", "dynamic_or_unresolved_call_boundary"), reasons
        )

    def test_external_and_star_imports_are_explicit_boundaries(self) -> None:
        star_module = _module(
            "app",
            "from mystery import *\ndef run():\n    unknown(input())\n",
        )
        star_result = analyze_python_family_coverage(
            star_module,
            frozenset({"app"}),
            frozenset({"CWE-78", "CWE-94"}),
            (),
        )
        external_module = _module(
            "external", "import vendor\ndef run():\n    vendor.execute(input())\n"
        )
        external_result = analyze_python_family_coverage(
            external_module,
            frozenset({"external"}),
            frozenset({"CWE-78", "CWE-94"}),
            (),
        )
        self.assertIn(
            "star_import_identity_boundary",
            {gap.reason_code for gap in star_result.gaps},
        )
        external_reasons = {gap.reason_code for gap in external_result.gaps}
        self.assertIn("external_dependency_import_not_analyzed", external_reasons)
        self.assertIn("external_dependency_call_not_analyzed", external_reasons)

    def test_unreviewed_sensitive_stdlib_namespace_fails_closed(self) -> None:
        module = _module(
            "app",
            "import subprocess\ndef run():\n"
            "    subprocess.CompletedProcess([], 0)\n",
        )
        result = analyze_python_family_coverage(
            module, frozenset({"app"}), frozenset({"CWE-78"}), ()
        )
        self.assertIn(
            "unreviewed_sensitive_stdlib_surface",
            {gap.reason_code for gap in result.gaps},
        )

    def test_result_is_deterministic_and_tampering_is_rejected(self) -> None:
        module = _module("app", "def run(callback):\n    callback(input())\n")
        first = analyze_python_family_coverage(
            module, frozenset({"app"}), frozenset({"CWE-78", "CWE-94"}), ()
        )
        second = analyze_python_family_coverage(
            module, frozenset({"app"}), frozenset({"CWE-94", "CWE-78"}), ()
        )
        self.assertEqual(first, second)
        tampered = replace(first, result_id="family-coverage:" + "0" * 64)
        self.assertIsNotNone(python_family_coverage_result_contract_error(tampered))
        with self.assertRaises(VerifierContractError):
            validate_python_family_coverage_result(tampered)

        malformed_gap = replace(
            first.gaps[0],
            sample_span=SourceSpan(-1, 0, 0, 0, 0, 0),
        )
        malformed = replace(first, gaps=(malformed_gap, *first.gaps[1:]))
        self.assertIsNotNone(python_family_coverage_result_contract_error(malformed))
        malformed_reason = replace(
            first.gaps[0],
            reason_code=cast(str, 7),
        )
        self.assertIsNotNone(
            python_family_coverage_result_contract_error(
                replace(first, gaps=(malformed_reason, *first.gaps[1:]))
            )
        )
        self.assertIsNotNone(
            python_family_coverage_result_contract_error(replace(first, cwe_ids=()))
        )


if __name__ == "__main__":
    unittest.main()
