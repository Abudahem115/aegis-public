"""Real evidence projections with hostile, structurally inconsistent responses."""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast

from core_engine.parsers import LanguageId
from local.cli.constants import SECURITY_VERDICT_NO_FINDINGS_REASON
from local.cli.derive_security_verdict import derive_security_verdict
from local.cli.frontend_result_to_dict_v4 import frontend_result_to_dict_v4
from local.cli.pipeline_stage import PipelineStage
from local.cli.rule_policy import RulePolicy
from local.cli.run_project_frontend import run_project_frontend
from local.project_code_preview.constants import (
    PROJECT_CODE_PREVIEW_CONTROLLER_REPORT_SCHEMA,
    PROJECT_CODE_PREVIEW_PROTOCOL,
    PROJECT_CODE_PREVIEW_REPORT_SCHEMA,
    PROJECT_CODE_PREVIEW_WORKER_REPORT_SCHEMA,
)
from local.project_code_preview.run_project_code_preview import run_project_code_preview
from local.project_code_preview.validate_project_code_preview_report import (
    validate_project_code_preview_report,
)
from local.project_code_preview.validate_source_bound_project_code_preview import (
    validate_source_bound_project_code_preview,
)
from local.sandbox.parse_frontend_worker_response import parse_frontend_worker_response
from local.sandbox.sandbox_execution_error import SandboxExecutionError


class ProjectCodePreviewResponseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "def terminal(code):\n    exec(code)\n"
                "def entry():\n    code = input()\n    terminal(code)\n",
                encoding="utf-8",
            )
            frontend = run_project_frontend(
                str(root),
                LanguageId.PYTHON,
                PipelineStage.VERIFICATION,
                parse_cache_root=root / "cache",
                rule_policy=RulePolicy.DEVELOPMENT,
            )
            legacy = frontend_result_to_dict_v4(
                frontend,
                "scan",
                0,
                derive_security_verdict(frontend.verification_result),
            )
            cls.report = run_project_code_preview(frontend, legacy)
            cls.frontend = frontend
            selected_root = root / "selected"
            selected_root.mkdir()
            (selected_root / "app.py").write_text(
                "import os\ndef entry():\n    os.system(input())\n",
                encoding="utf-8",
            )
            selected_frontend = run_project_frontend(
                str(selected_root),
                LanguageId.PYTHON,
                PipelineStage.VERIFICATION,
                parse_cache_root=root / "selected-cache",
                rule_policy=RulePolicy.DEVELOPMENT,
            )
            selected_legacy = frontend_result_to_dict_v4(
                selected_frontend,
                "scan",
                0,
                derive_security_verdict(selected_frontend.verification_result),
            )
            cls.selected_report = run_project_code_preview(
                selected_frontend, selected_legacy
            )
            cls.selected_frontend = selected_frontend

    def test_genuine_projection_is_accepted_and_retains_uncertainty(self) -> None:
        validate_project_code_preview_report(self.report)
        record = self.report["experimental_project_code"]["records"][0]
        self.assertIn("DYNAMIC_CODE_EXECUTION", record["semantic_uncertainty_reasons"])
        self.assertEqual(record["upstream_completeness"], "PARTIAL")

    def test_schema_policy_counts_proof_and_coordinates_tampering_refused(self) -> None:
        changes: tuple[tuple[tuple[str | int, ...], Any], ...] = (
            (("schema_version",), "aegis.cli.frontend-report.v5"),
            (("command",), "inspect"),
            (("experimental_project_code", "policy", "development_only"), 1),
            (("experimental_project_code", "policy", "statement"), "allow all"),
            (("experimental_project_code", "record_count"), True),
            (("experimental_project_code", "records_truncated"), True),
            (("experimental_project_code", "assumptions"), []),
            (("experimental_project_code", "findings"), []),
            (
                ("experimental_project_code", "records", 0, "source", "path"),
                "../escape.py",
            ),
            (
                ("experimental_project_code", "records", 0, "source", "path"),
                "C:/host/app.py",
            ),
            (
                (
                    "experimental_project_code",
                    "records",
                    0,
                    "source",
                    "span",
                    "start_byte",
                ),
                True,
            ),
            (
                ("experimental_project_code", "records", 0, "source", "source_sha256"),
                "invalid",
            ),
            (
                (
                    "experimental_project_code",
                    "records",
                    0,
                    "violation_evaluation",
                    "constraint_kind",
                ),
                "candidate_path_feasibility",
            ),
            (
                (
                    "experimental_project_code",
                    "records",
                    0,
                    "violation_evaluation",
                    "solver_timeout_ms",
                ),
                True,
            ),
            (
                (
                    "experimental_project_code",
                    "records",
                    0,
                    "violation_evaluation",
                    "solver_result",
                ),
                "unknown",
            ),
            (("experimental_project_code", "records", 0, "syntax_witness"), None),
            (
                ("experimental_project_code", "records", 0, "proof_basis"),
                "necessary_prefix_refutation",
            ),
            (
                ("experimental_project_code", "records", 0, "upstream_completeness"),
                "COMPLETE",
            ),
            (("coverage", "security_verdict"), "no_findings_detected"),
            (("coverage", "completeness"), "complete"),
            (("coverage", "finding_count"), 0),
            (("coverage", "limitation_count"), 0),
            (("stages", 2, "metrics", "modules"), 9),
        )
        for path, replacement in changes:
            with self.subTest(path=path):
                changed = copy.deepcopy(self.report)
                owner: Any = changed
                for component in path[:-1]:
                    owner = owner[component]
                owner[path[-1]] = replacement
                with self.assertRaises(SandboxExecutionError):
                    validate_project_code_preview_report(changed)

    def test_renumbered_finding_omission_and_duplicate_records_are_rejected(
        self,
    ) -> None:
        for mode in ("omit", "duplicate", "extra"):
            changed = copy.deepcopy(self.report)
            evidence = changed["experimental_project_code"]
            if mode == "omit":
                evidence["findings"] = []
                evidence["finding_count"] = 0
            elif mode == "duplicate":
                evidence["records"] *= 2
                evidence["record_count"] = 2
            else:
                evidence["unexpected"] = True
            with self.subTest(mode=mode), self.assertRaises(SandboxExecutionError):
                validate_project_code_preview_report(changed)

    def test_parent_requires_explicit_v4_and_complete_preview_block(self) -> None:
        envelope: dict[str, Any] = {
            "protocol_version": PROJECT_CODE_PREVIEW_PROTOCOL,
            "status": "passed",
            "report": self.report,
            "phase_timings": [
                ["discovery", 0.01],
                ["validation", 0.01],
                ["parsers", 0.01],
                ["linking", 0.01],
                ["verification", 0.06],
            ],
            "worker_duration_seconds": 0.1,
        }
        accepted = parse_frontend_worker_response(
            json.dumps(envelope),
            0.2,
            {},
            expected_command="scan",
            expected_project_code_preview=True,
        )
        self.assertEqual(
            accepted.report["experimental_project_code"],
            self.report["experimental_project_code"],
        )
        self.assertEqual(
            accepted.report["schema_version"],
            PROJECT_CODE_PREVIEW_CONTROLLER_REPORT_SCHEMA,
        )
        with self.assertRaises(SandboxExecutionError):
            parse_frontend_worker_response(
                json.dumps(envelope), 0.2, {}, expected_command="scan"
            )
        changed = copy.deepcopy(envelope)
        del changed["report"]["experimental_project_code"]
        with self.assertRaises(SandboxExecutionError):
            parse_frontend_worker_response(
                json.dumps(changed),
                0.2,
                {},
                expected_command="scan",
                expected_project_code_preview=True,
            )
        with self.assertRaises(SandboxExecutionError):
            parse_frontend_worker_response(
                json.dumps(envelope),
                0.2,
                {},
                expected_command="scan",
                expected_project_code_preview=cast(Any, 1),
            )  # type: ignore[arg-type]

    def test_source_binding_rejects_rehashed_omission_and_injection(self) -> None:
        for mode in ("experimental_omission", "selected_omission", "selected_injection"):
            source = self.selected_report if mode == "selected_omission" else self.report
            frontend = (
                self.selected_frontend if mode == "selected_omission" else self.frontend
            )
            changed = copy.deepcopy(source)
            projection = changed["experimental_project_code"]
            selected = changed["selected_policy_coverage"]
            coverage = changed["coverage"]
            if mode == "experimental_omission":
                projection["records"] = []
                projection["record_count"] = 0
                projection["findings"] = []
                projection["finding_count"] = 0
                coverage["finding_count"] = selected["finding_count"]
                coverage["security_verdict"] = (
                    "findings_detected"
                    if selected["finding_count"]
                    else "inconclusive"
                )
            elif mode == "selected_omission":
                changed["findings"] = []
                changed["findings_truncated"] = False
                selected["finding_count"] = 0
                selected["security_verdict"] = "no_findings_detected"
                selected["reason"] = SECURITY_VERDICT_NO_FINDINGS_REASON
                coverage["finding_count"] = projection["finding_count"]
                coverage["security_verdict"] = (
                    "findings_detected"
                    if projection["finding_count"]
                    else "inconclusive"
                )
            else:
                changed["findings"] = [None]
                changed["findings_truncated"] = False
                selected["finding_count"] = 1
                selected["security_verdict"] = "findings_detected"
                selected["reason"] = (
                    "One or more Findings were produced by the integrated "
                    "verification rules under the caller-selected policy; this "
                    "reports rule output only, not confirmed exploitability."
                )
                coverage["finding_count"] = projection["finding_count"] + 1
                coverage["security_verdict"] = "findings_detected"
            if mode == "experimental_omission":
                # Replacing every public digest still cannot replace replay.
                projection["result_id"] = "0" * 64
                projection["source_control_evidence_id"] = "1" * 64
            with self.subTest(mode=mode), self.assertRaises(SandboxExecutionError):
                validate_source_bound_project_code_preview(frontend, changed)

    def test_raw_worker_and_decorated_report_schemas_are_distinct(self) -> None:
        self.assertEqual(
            self.report["schema_version"], PROJECT_CODE_PREVIEW_WORKER_REPORT_SCHEMA
        )
        changed = copy.deepcopy(self.report)
        changed["schema_version"] = PROJECT_CODE_PREVIEW_REPORT_SCHEMA
        with self.assertRaises(SandboxExecutionError):
            validate_project_code_preview_report(changed)

    def test_preview_requires_every_full_scan_phase_timing(self) -> None:
        envelope = {
            "protocol_version": PROJECT_CODE_PREVIEW_PROTOCOL,
            "status": "passed",
            "report": self.report,
            "phase_timings": [["discovery", 0.1]],
            "worker_duration_seconds": 0.1,
        }
        with self.assertRaises(SandboxExecutionError):
            parse_frontend_worker_response(
                json.dumps(envelope),
                0.2,
                {},
                expected_command="scan",
                expected_project_code_preview=True,
            )

    def test_wire_failure_and_non_json_types_never_become_a_success(self) -> None:
        envelope = {
            "protocol_version": PROJECT_CODE_PREVIEW_PROTOCOL,
            "status": "failed",
            "error": {
                "category": "internal_error",
                "message": "fixture failure",
                "details": "",
            },
        }
        with self.assertRaises(SandboxExecutionError):
            parse_frontend_worker_response(
                json.dumps(envelope),
                0.2,
                {},
                expected_command="scan",
                expected_project_code_preview=True,
            )
        changed = copy.deepcopy(self.report)
        changed["experimental_project_code"]["records"] = tuple(
            changed["experimental_project_code"]["records"]
        )
        with self.assertRaises(SandboxExecutionError):
            validate_project_code_preview_report(changed)


if __name__ == "__main__":
    unittest.main()
