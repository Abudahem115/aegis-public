"""Run the parser runtime diagnostic inside the bounded worker."""

from core_engine.parsers import LanguageId
from local.cli.pipeline_stage import PipelineStage

from .isolated_execution import IsolatedExecution
from .run_isolated_frontend import run_isolated_frontend


def run_isolated_doctor() -> IsolatedExecution:
    """Return the real parser probe without loading native parsing in the controller."""

    return run_isolated_frontend(
        "",
        LanguageId.PYTHON,
        PipelineStage.VALIDATION,
        "doctor",
        0,
    )
