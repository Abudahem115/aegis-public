from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class CLIEntrypointIntegrationTests(unittest.TestCase):
    def test_module_entrypoint_scans_a_real_project(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / "main.py").write_bytes(b"print('hello')\n")
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "local.cli",
                    "scan",
                    str(project),
                    "--format",
                    "json",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        report = json.loads(completed.stdout)
        self.assertEqual(report["command"], "scan")
        self.assertEqual(report["project"]["language"], "python")
        self.assertEqual(report["coverage"]["completed_through"], "verification")
        self.assertEqual(report["coverage"]["security_verdict"], "no_findings_detected")


if __name__ == "__main__":
    unittest.main()
