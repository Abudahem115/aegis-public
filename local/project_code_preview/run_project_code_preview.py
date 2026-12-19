"""Bridge captured frontend inputs to the opt-in experimental code policy."""

from typing import Any

from local.cli.frontend_result import FrontendResult

from .assemble_project_code_preview_report import assemble_project_code_preview_report
from .build_project_code_preview import build_project_code_preview
from .validate_source_bound_project_code_preview import (
    validate_source_bound_project_code_preview,
)


def run_project_code_preview(
    frontend: FrontendResult, report: dict[str, Any]
) -> dict[str, Any]:
    combined = assemble_project_code_preview_report(
        report, build_project_code_preview(frontend)
    )
    # The second replay is intentional in this development-only path.  It makes
    # the report an exact consequence of captured inputs rather than trusting
    # counts, caller-supplied digests, or the first serialization pass.
    validate_source_bound_project_code_preview(frontend, combined)
    return combined
