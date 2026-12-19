"""Explicit deterministic ordering for ProjectVerificationInput.modules."""

from .project_verification_input_module import ProjectVerificationInputModule


def project_verification_input_module_order_key(
    value: ProjectVerificationInputModule,
) -> str:
    """Order analyzed modules by their own identifier."""

    return value.module_id
