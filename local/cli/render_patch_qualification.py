"""Render combined security and functional patch qualification evidence."""

from local.patching.patch_qualification import PatchQualification

from .sanitize_terminal_value import sanitize_terminal_value


def render_patch_qualification(qualification: PatchQualification) -> str:
    """Show both before/after test states and the content-addressed image."""

    baseline_status = sanitize_terminal_value(qualification.baseline_test.status.value)
    patched_status = sanitize_terminal_value(qualification.patched_test.status.value)
    image_id = sanitize_terminal_value(
        qualification.baseline_test.image_id or "unresolved"
    )
    state = sanitize_terminal_value(qualification.state.value)
    return "\n".join(
        (
            "FUNCTIONAL PATCH QUALIFICATION",
            "------------------------------------------------------------------------",
            f"  BASELINE    [{str(baseline_status).upper()}]",
            f"  PATCHED     [{str(patched_status).upper()}]",
            f"  IMAGE       {image_id}",
            f"  APPLY GATE  [{str(state).upper()}]",
        )
    )
