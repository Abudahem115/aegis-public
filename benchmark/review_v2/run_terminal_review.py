"""Private source-only terminal review with explicit confirmation and resume."""

import json
from datetime import date
from pathlib import Path

from benchmark.adjudication_review.parse_review_date import parse_review_date

from .blank_review_rows import blank_review_rows
from .build_review_bundle import build_review_bundle
from .constants import MAX_CELL_CHARS
from .load_terminal_state import load_terminal_state
from .prompt_sample_decision import prompt_sample_decision
from .prompt_terminal_value import prompt_terminal_value
from .save_terminal_state import save_terminal_state
from .terminal_state_lock import terminal_state_lock
from .terminal_state_path import terminal_state_path
from .terminal_text import terminal_text
from .validate_terminal_state import validate_terminal_state


def run_terminal_review(
    root: Path,
    state_path: Path,
    *,
    reviewer: str | None = None,
    review_date: str | None = None,
    review_id: str | None = None,
) -> int:
    target = terminal_state_path(root, state_path)
    print(
        "AEGis / HUMAN REVIEW V2\nSource only. No sample execution. No suggested answers.\nChecking frozen inputs..."
    )
    packet, _ = build_review_bundle(root)
    help_text = "\n\n".join(
        f"{ref['citation_id']} | {ref['path']}:{ref['first_line']}\n{ref['excerpt']}"
        for ref in packet["policy_references"]
    )
    with terminal_state_lock(target):
        state, saved_bytes = load_terminal_state(packet, target)
        selected = [
            index
            for index, row in enumerate(state["rows"])
            if (
                row["review_id"] == review_id
                if review_id
                else row["review_status"] == "PENDING"
            )
        ]
        if review_id is not None and not selected:
            raise ValueError("unknown neutral review ID; use R2-0001 through R2-0162")
        if not selected:
            print(json.dumps(validate_terminal_state(packet, state), indent=2))
            print(
                "No untouched samples. Use --review-id R2-XXXX to revisit a discussion/decision."
            )
            return 0
        print(
            terminal_text(
                "\nReview assumptions:\n" + "\n".join(packet["context"]["assumptions"])
            )
        )
        print(terminal_text(help_text))
        try:
            reviewer = reviewer or prompt_terminal_value(
                "Your full reviewer name (q quit)"
            )
            review_date = review_date or prompt_terminal_value(
                f"Review date YYYY-MM-DD [Enter: {date.today().isoformat()}]",
                default=date.today().isoformat(),
            )
            parse_review_date(review_date)
            if (
                not reviewer.strip()
                or len(reviewer) > MAX_CELL_CHARS
                or not reviewer.isprintable()
            ):
                raise ValueError("invalid reviewer name")
            recorded_names = {
                row["reviewer"] for row in state["rows"] if row["reviewer"]
            }
            if recorded_names and recorded_names != {reviewer}:
                raise ValueError(
                    "another reviewer owns this sidecar; use a separate --state filename"
                )
            context = prompt_terminal_value(
                "Review assumptions [1 accept | 2 disputed | q quit]",
                {"1": "accepted", "2": "disputed"},
                help_text=help_text,
            )
            exposed = any(
                row["blinding_attestation"] == "prior_exposure" for row in state["rows"]
            )
            if exposed:
                print(
                    "Prior exposure already disclosed in this sidecar; it cannot be silently erased."
                )
            exposure_prompt = (
                "Previously disclosed exposure [2 acknowledge | q quit]"
                if exposed
                else "Seen proposed labels or AEGis outputs for this v2 revision? [1 no | 2 yes/unsure | q quit]"
            )
            blinding = prompt_terminal_value(
                exposure_prompt,
                {"2": "prior_exposure"}
                if exposed
                else {"1": "not_consulted", "2": "prior_exposure"},
                help_text=help_text,
            )
            if blinding == "prior_exposure":
                print(
                    "Your decisions will be saved as NEEDS_DISCUSSION, not certified blind approvals."
                )
            blanks = blank_review_rows(packet)
            for index in selected:
                sample = packet["samples"][index]
                print("\n" + "=" * 72)
                print(
                    f"SAMPLE {index + 1}/{packet['sample_count']} | {sample['review_id']}"
                )
                print(f"Source SHA-256: {sample['source_sha256']}")
                print("-" * 72)
                for number, line in enumerate(sample["source"].splitlines(), 1):
                    print(terminal_text(f"{number:4} | {line}"))
                row = prompt_sample_decision(
                    packet,
                    blanks[index],
                    reviewer=reviewer,
                    review_date=review_date,
                    context=context,
                    blinding=blinding,
                    help_text=help_text,
                )
                if row is None:
                    print(
                        "Skipped; previous state unchanged. It remains available on resume."
                    )
                    continue
                # Revalidate the real inputs after a potentially long human pause.
                fresh, _ = build_review_bundle(root)
                if fresh != packet:
                    raise ValueError(
                        "review inputs changed while deciding; decision was NOT saved"
                    )
                state["rows"][index] = row
                saved_bytes = save_terminal_state(packet, target, state, saved_bytes)
                progress = validate_terminal_state(packet, state)
                print(
                    f"SAVED {sample['review_id']} | approved {progress['approved']} | "
                    f"discussion {progress['needs_discussion']} | untouched {progress['untouched']}"
                )
            print(
                "Session finished. Saved decisions do not freeze the corpus or authorize experiments."
            )
        except (EOFError, KeyboardInterrupt):
            print(
                "\nStopped. Only previously confirmed and saved decisions were retained."
            )
        print(terminal_text(f"Resume with the same command. State: {target}"))
    return 0
