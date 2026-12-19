"""Collect an individual human decision, never a representative group answer."""

from typing import Any

from .prompt_terminal_value import prompt_terminal_value
from .terminal_text import terminal_text


def prompt_sample_decision(
    packet: dict[str, Any],
    blank: dict[str, str],
    *,
    reviewer: str,
    review_date: str,
    context: str,
    blinding: str,
    help_text: str,
) -> dict[str, str] | None:
    citations = {item["citation_id"] for item in packet["policy_references"]}
    while True:
        truth = prompt_terminal_value(
            "Security [1/v vulnerable | 2 safe | s skip | d discuss | h help | q quit]",
            {
                "1": "vulnerable",
                "v": "vulnerable",
                "2": "safe",
                "s": "skip",
                "d": "discuss",
            },
            help_text=help_text,
        )
        if truth == "skip":
            return None
        row = blank.copy()
        row.update(
            reviewer=reviewer,
            review_date=review_date,
            context_acceptance=context,
            blinding_attestation=blinding,
        )
        if truth != "discuss":
            row["security_ground_truth"] = truth
            row["scope_status"] = prompt_terminal_value(
                "Scope [1/i in_scope | 2/o out_of_scope | h policies | q quit]",
                {
                    "1": "in_scope",
                    "i": "in_scope",
                    "2": "out_of_scope",
                    "o": "out_of_scope",
                },
                help_text=help_text,
            )
            if row["scope_status"] == "out_of_scope":
                print(terminal_text(help_text))
                while True:
                    citation = prompt_terminal_value(
                        "Policy IDs (comma-separated)", help_text=help_text
                    )
                    supplied = {
                        value.strip().upper()
                        for value in citation.split(",")
                        if value.strip()
                    }
                    if supplied and supplied.issubset(citations):
                        row["scope_citation"] = ",".join(sorted(supplied))
                        break
                    print(
                        "Use the supplied policy IDs; use q if the scope requires discussion."
                    )
        row["reviewer_notes"] = prompt_terminal_value(
            "Your reason (source -> operation; for out_of_scope explain the policy match)",
            help_text=help_text,
        )
        row["review_status"] = (
            "APPROVED"
            if truth != "discuss"
            and context == "accepted"
            and blinding == "not_consulted"
            else "NEEDS_DISCUSSION"
        )
        print(
            terminal_text(
                f"\nDecision: {row['review_id']} | {row['security_ground_truth'] or 'undecided'} | "
                f"{row['scope_status'] or 'undecided'}\nReviewer: {reviewer} | Date: {review_date}\n"
                f"Context: {context} | Exposure: {blinding}\nPolicy: {row['scope_citation'] or '-'}\n"
                f"Reason: {row['reviewer_notes']}\nRecord status: {row['review_status']}"
            )
        )
        if row["review_status"] == "NEEDS_DISCUSSION":
            print(
                "This records your assessment, but does NOT count as completed blind adjudication."
            )
        confirmation = prompt_terminal_value(
            "Confirm [y save | r redo | s skip | q quit]",
            {"y": "save", "r": "redo", "s": "skip"},
            help_text=help_text,
        )
        if confirmation == "save":
            return row
        if confirmation == "skip":
            return None
