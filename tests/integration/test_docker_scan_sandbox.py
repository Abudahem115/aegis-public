"""Opt-in live parity evidence for the Docker full-scan sandbox."""

import os
import tempfile
import unittest
from pathlib import Path

from core_engine.parsers import LanguageId
from local.cli.pipeline_stage import PipelineStage
from local.sandbox.constants import DEFAULT_SCAN_IMAGE
from local.sandbox.run_docker_frontend import run_docker_frontend
from local.sandbox.run_isolated_frontend import run_isolated_frontend


@unittest.skipUnless(
    os.environ.get("AEGIS_RUN_DOCKER_SCAN_TESTS") == "1",
    "set AEGIS_RUN_DOCKER_SCAN_TESTS=1 to exercise the local Docker daemon",
)
class DockerScanSandboxIntegrationTests(unittest.TestCase):
    maxDiff = None

    def test_container_and_process_produce_the_same_semantic_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text(
                "import os\ncommand = input()\nos.system(command)\n",
                encoding="utf-8",
            )
            process_execution = run_isolated_frontend(
                directory,
                LanguageId.PYTHON,
                PipelineStage.VERIFICATION,
                "scan",
                0,
            )
            container_execution = run_docker_frontend(
                directory,
                LanguageId.PYTHON,
                PipelineStage.VERIFICATION,
                "scan",
                0,
                image_reference=os.environ.get(
                    "AEGIS_SCAN_IMAGE",
                    DEFAULT_SCAN_IMAGE,
                ),
            )

        process_report = dict(process_execution.report)
        container_report = dict(container_execution.report)
        process_report.pop("execution_environment")
        container_report.pop("execution_environment")
        process_coverage = process_report["coverage"]["family_coverage"]
        container_coverage = container_report["coverage"]["family_coverage"]
        self.assertEqual(len(process_coverage["project_verification_result_id"]), 64)
        self.assertEqual(len(container_coverage["project_verification_result_id"]), 64)
        process_coverage["project_verification_result_id"] = "<environment-bound>"
        container_coverage["project_verification_result_id"] = "<environment-bound>"
        self.assertEqual(container_report, process_report)
        self.assertEqual(
            container_execution.report["execution_environment"]["network_mode"],
            "none",
        )


if __name__ == "__main__":
    unittest.main()
