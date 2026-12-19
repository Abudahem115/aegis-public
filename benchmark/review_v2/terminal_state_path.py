"""Keep terminal responses in a dedicated sidecar below repository outputs."""

from pathlib import Path


def terminal_state_path(root: Path, path: Path) -> Path:
    root = root.resolve()
    target = path if path.is_absolute() else root / path
    if not target.name.endswith(".review.json"):
        raise ValueError("choose a dedicated filename ending in .review.json")
    for component in (target, *target.parents):
        if component == root:
            break
        if component.is_symlink() or component.is_junction():
            raise ValueError(
                "terminal state path may not pass through filesystem links"
            )
    target = target.resolve()
    allowed = root / "outputs"
    if not target.is_relative_to(allowed) or target.parent == allowed:
        raise ValueError(
            "terminal state must be inside a subdirectory of repository outputs/"
        )
    return target
