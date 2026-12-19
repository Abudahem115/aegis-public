"""Render one sample without proposed labels or AEGis output."""

from pathlib import Path

from .review_candidate import ReviewCandidate


def render_review_sample(
    candidate: ReviewCandidate,
    source_paths: tuple[Path, ...],
) -> str:
    """Return a line-numbered source-only review view."""

    lines = [
        "=" * 78,
        f"SAMPLE  {candidate.row['sample_id']}",
        f"FAMILY  {candidate.row['cwe_id']}",
        f"ORIGIN  {candidate.origin}",
        "AEGis output and proposed labels are intentionally hidden.",
    ]
    for path in source_paths:
        lines.extend(("-" * 78, f"FILE  {path.name}"))
        source_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        lines.extend(
            f"{line_number:>4} | {line}"
            for line_number, line in enumerate(source_lines, start=1)
        )
    lines.append("=" * 78)
    return "\n".join(lines)
