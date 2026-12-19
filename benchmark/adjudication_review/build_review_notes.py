"""Build a transparent process note from the human's two decisions."""

from pathlib import Path


def build_review_notes(
    source_paths: tuple[Path, ...],
    security_truth: str,
    scope_status: str,
    expected_behavior: str,
) -> str:
    """Describe what was reviewed without fabricating a technical rationale."""

    filenames = ", ".join(path.name for path in source_paths)
    return (
        f"Human reviewer classified the source in {filenames} as {security_truth} "
        f"and {scope_status} after tool-output-blind inspection; expected behavior "
        f"was derived as {expected_behavior}."
    )
