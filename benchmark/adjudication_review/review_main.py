"""Private process boundary for benchmark human adjudication."""

from collections.abc import Sequence
from pathlib import Path

from .build_review_argument_parser import build_review_argument_parser
from .compute_review_progress import compute_review_progress
from .finalize_review_records import finalize_review_records
from .parse_review_date import parse_review_date
from .run_review_session import run_review_session


def review_main(argv: Sequence[str] | None = None) -> int:
    """Dispatch review, progress, or fail-closed finalization."""

    parser = build_review_argument_parser()
    arguments = parser.parse_args(argv)
    project_root = Path(__file__).resolve().parents[2]
    if arguments.action == "status":
        progress = compute_review_progress(project_root)
        print(
            f"Approved: {progress.approved}/{progress.total}\n"
            f"Pending:  {progress.pending}/{progress.total}"
        )
        return 0
    if arguments.action == "finalize":
        try:
            count = finalize_review_records(project_root)
        except (OSError, KeyError, TypeError, ValueError) as error:
            parser.error(str(error))
        print(
            f"Synchronized {count} human reviews. Manifests remain unfrozen "
            "pending the final audit."
        )
        return 0
    if not arguments.reviewer or not arguments.reviewer.strip():
        parser.error("--reviewer is required for the review action")
    try:
        review_date = parse_review_date(arguments.review_date)
        external_root = (
            Path(arguments.external_root).resolve()
            if arguments.external_root is not None
            else None
        )
        return run_review_session(
            project_root,
            arguments.reviewer.strip(),
            review_date,
            external_root,
            arguments.sample_id,
        )
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(str(error))
    return 2
