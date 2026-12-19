"""Select unchanged contracts in a disposable workspace; execute only in Docker."""

import json
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.run_docker_functional_test import run_docker_functional_test

from .functional_result_record import functional_result_record


def run_case_suite(
    root: Path,
    sample_id: str,
    axis: str,
    image: str,
    relative_path: str | None = None,
    replacement: bytes | None = None,
    *,
    runner: Callable[..., FunctionalTestResult] = run_docker_functional_test,
) -> dict[str, Any]:
    """Do not import or execute fixture code in the host process."""
    security_root = root / "benchmark/datasets/rq5-security-v2"
    cases = json.loads((security_root / "cases.json").read_text(encoding="utf-8"))
    if sample_id not in cases or axis not in {
        "functional",
        "integration",
        "security",
        "witness",
    }:
        raise ValueError("Unknown fixed sample or test axis.")
    config = cases[sample_id]
    allowed = {config["target_module"] + ".py", config["consumer_module"] + ".py"}
    if (relative_path is None) != (replacement is None) or (
        relative_path is not None and relative_path not in allowed
    ):
        raise ValueError("Overlay must target an owned application module.")
    project = root / "benchmark/datasets/rq5-patch-v2" / sample_id
    phase = (
        FunctionalTestPhase.BASELINE
        if replacement is None
        else FunctionalTestPhase.PATCHED
    )
    with tempfile.TemporaryDirectory(prefix="aegis-rq5-measure-") as temporary:
        work = Path(temporary)
        (work / "tests").mkdir()
        for name in sorted(allowed):
            shutil.copyfile(project / name, work / name)
        shutil.copyfile(project / "tests/__init__.py", work / "tests/__init__.py")
        if axis in {"functional", "integration"}:
            shutil.copyfile(
                project / "tests/test_behavior.py", work / "behavior_contract.py"
            )
            selected = (
                "FunctionalBehaviorTests"
                if axis == "functional"
                else "IntegrationBehaviorTests"
            )
            (work / "tests/test_selected.py").write_text(
                f"from behavior_contract import {selected}\n", encoding="utf-8"
            )
        else:
            shutil.copyfile(
                security_root / "security_contract.py", work / "tests/test_selected.py"
            )
            (work / "security-config.json").write_text(
                json.dumps({**config, "expect_execution": axis == "witness"}),
                encoding="utf-8",
            )
        result = runner(phase, str(work), image, relative_path, replacement)
    return functional_result_record(result, image, phase)
