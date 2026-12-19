"""Command-line presentation for the read-only shared preflight."""

from pathlib import Path

from .run_all import run_all


def main() -> int:
    """Print each invariant's state; exit 1 if any is violated."""

    root = Path(__file__).resolve().parents[3]
    results = run_all(root)
    violated = 0
    for name, problems in results.items():
        if problems:
            violated += 1
            print(f"FAIL  {name}")
            for problem in problems:
                print(f"        {problem}")
        else:
            print(f"ok    {name}")
    if violated:
        print(
            f"\n{violated} shared invariant(s) violated. These protect ground "
            "the other agent may be standing on, or a frozen artifact. Do not "
            "commit; resolve or hand back first."
        )
        return 1
    print("\nAll shared invariants hold.")
    return 0
