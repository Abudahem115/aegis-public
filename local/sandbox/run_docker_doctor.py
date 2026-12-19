"""Run the parser runtime diagnostic inside a locked-down Docker container."""

import subprocess  # nosec B404
import tempfile
from collections.abc import Callable

from core_engine.parsers import LanguageId
from local.cli.pipeline_stage import PipelineStage

from .constants import DEFAULT_SCAN_IMAGE
from .isolated_execution import IsolatedExecution
from .run_docker_frontend import run_docker_frontend


def run_docker_doctor(
    image_reference: str = DEFAULT_SCAN_IMAGE,
    process_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    signing_key_path: str | None = None,
    signature_path: str | None = None,
) -> IsolatedExecution:
    """Return the real parser probe from inside the pinned scan container.

    The worker's doctor branch never reads project_path, so this mounts a
    fresh, dedicated, empty directory -- never a real project and never the
    shared host temp root -- purely to satisfy run_docker_frontend's mount
    validation, then discards it immediately after.
    """

    with tempfile.TemporaryDirectory(prefix="aegis-doctor-") as placeholder:
        return run_docker_frontend(
            placeholder,
            LanguageId.PYTHON,
            PipelineStage.VALIDATION,
            "doctor",
            0,
            image_reference=image_reference,
            process_runner=process_runner,
            signing_key_path=signing_key_path,
            signature_path=signature_path,
        )
