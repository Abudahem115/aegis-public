"""Exact versioned opt-in request boundary and refusal before source analysis."""

import io
import json
import unittest
from typing import Any
from unittest.mock import patch

from core_engine.parsers import LanguageId
from local.cli.pipeline_stage import PipelineStage
from local.cli.rule_policy import RulePolicy
from local.project_code_preview.constants import PROJECT_CODE_PREVIEW_PROTOCOL
from local.sandbox.create_frontend_worker_request import create_frontend_worker_request
from local.sandbox.run_frontend_worker import run_frontend_worker
from local.sandbox.sandbox_execution_error import SandboxExecutionError


class ProjectCodePreviewProtocolTests(unittest.TestCase):
    def request(self, **options: Any) -> str:
        if options.get("experimental_project_code") is True and "rule_policy" not in options:
            options["rule_policy"] = RulePolicy.DEVELOPMENT
        return create_frontend_worker_request(
            "C:/synthetic-project",
            LanguageId.PYTHON,
            PipelineStage.VERIFICATION,
            "scan",
            0,
            1_073_741_824,
            60,
            "C:/synthetic-cache",
            **options,
        )

    def test_v2_golden_bytes_are_not_changed(self) -> None:
        golden = (
            '{"changed_relative_paths":null,"command":"scan","cpu_limit_seconds":60,'
            '"detail_limit":0,"excluded_dirs":[],"language_id":"python",'
            '"memory_limit_bytes":1073741824,"parse_cache_root":"C:/synthetic-cache",'
            '"project_path":"C:/synthetic-project","protocol_version":"aegis.frontend-worker/2.0.0",'
            '"stop_after":"verification"}'
        )
        self.assertEqual(self.request(), golden)
        self.assertEqual(self.request(experimental_project_code=False), golden)

    def test_v3_and_v4_have_distinct_additive_fields(self) -> None:
        baseline = json.loads(self.request())
        benchmark = json.loads(self.request(benchmark_evidence=True))
        self.assertIs(benchmark.pop("benchmark_evidence"), True)
        self.assertEqual(benchmark["protocol_version"], "aegis.frontend-worker/3.0.0")
        benchmark["protocol_version"] = baseline["protocol_version"]
        self.assertEqual(benchmark, baseline)

        preview = json.loads(self.request(experimental_project_code=True))
        self.assertIs(preview.pop("experimental_project_code"), True)
        self.assertEqual(preview.pop("rule_policy"), "development")
        self.assertEqual(preview["protocol_version"], PROJECT_CODE_PREVIEW_PROTOCOL)
        preview["protocol_version"] = baseline["protocol_version"]
        self.assertEqual(preview, baseline)

    def test_creator_refuses_incompatible_and_non_boolean_preview(self) -> None:
        for options in (
            {"experimental_project_code": 1},
            {"experimental_project_code": "true"},
            {"experimental_project_code": True, "benchmark_evidence": True},
            {"experimental_project_code": True, "changed_relative_paths": ()},
            {
                "experimental_project_code": True,
                "rule_policy": RulePolicy.REVIEWED,
            },
        ):
            with (
                self.subTest(options=options),
                self.assertRaises(SandboxExecutionError),
            ):
                self.request(**options)

    def test_worker_refuses_malformed_preview_before_resource_setup_and_analysis(
        self,
    ) -> None:
        base = json.loads(self.request(experimental_project_code=True))
        mutations: tuple[dict[str, Any], ...] = (
            {"experimental_project_code": False},
            {"experimental_project_code": 1},
            {"experimental_project_code": "true"},
            {"experimental_project_code": None},
            {"command": "doctor"},
            {"command": "inspect"},
            {"stop_after": "parsers"},
            {"changed_relative_paths": []},
            {"benchmark_evidence": True},
            {"protocol_version": "aegis.frontend-worker/2.0.0"},
        )
        cases = [base | change for change in mutations]
        cases.append(
            {
                key: value
                for key, value in base.items()
                if key != "experimental_project_code"
            }
        )
        for request in cases:
            with (
                self.subTest(request=request),
                patch("local.sandbox.run_frontend_worker.sys.stdin") as stdin,
                patch(
                    "local.sandbox.run_frontend_worker.apply_posix_resource_limits"
                ) as resources,
                patch(
                    "local.sandbox.run_frontend_worker.run_project_frontend"
                ) as analyze,
            ):
                stdin.buffer = io.BytesIO(json.dumps(request).encode())
                with self.assertRaises((ValueError, SandboxExecutionError)):
                    run_frontend_worker()
                analyze.assert_not_called()
                resources.assert_not_called()

    def test_preview_failure_retains_v4_envelope(self) -> None:
        request = self.request(experimental_project_code=True)
        output = io.BytesIO()
        with (
            patch("local.sandbox.run_frontend_worker.sys.stdin") as stdin,
            patch("local.sandbox.run_frontend_worker.sys.stdout") as stdout,
            patch("local.sandbox.run_frontend_worker.apply_posix_resource_limits"),
            patch(
                "local.sandbox.run_frontend_worker.run_project_frontend",
                side_effect=ValueError("fixture failure"),
            ),
        ):
            stdin.buffer = io.BytesIO(request.encode())
            stdout.buffer = output
            self.assertEqual(run_frontend_worker(), 0)
        response = json.loads(output.getvalue())
        self.assertEqual(response["protocol_version"], PROJECT_CODE_PREVIEW_PROTOCOL)
        self.assertEqual(response["status"], "failed")
        self.assertNotIn("report", response)


if __name__ == "__main__":
    unittest.main()
