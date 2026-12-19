"""Bind every projected row to an independent replay of captured sources."""

from local.cli.derive_security_verdict import derive_security_verdict
from local.cli.frontend_result import FrontendResult
from local.cli.frontend_result_to_dict_v4 import frontend_result_to_dict_v4
from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .assemble_project_code_preview_report import assemble_project_code_preview_report
from .build_project_code_preview import build_project_code_preview
from .validate_project_code_preview_report import validate_project_code_preview_report


def validate_source_bound_project_code_preview(
    frontend: FrontendResult, value: object
) -> None:
    """Reject any omission or injection relative to fresh source-bound replay."""

    validate_project_code_preview_report(value)
    base = frontend_result_to_dict_v4(
        frontend,
        "scan",
        0,
        derive_security_verdict(frontend.verification_result),
    )
    expected = assemble_project_code_preview_report(
        base, build_project_code_preview(frontend)
    )
    if value != expected:
        raise SandboxExecutionError(
            "Project-code preview differs from exhaustive source-bound replay."
        )
