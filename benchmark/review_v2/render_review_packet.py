"""Render neutral source identifiers and declared policies without predictions."""

from typing import Any


def render_review_packet(packet: dict[str, Any]) -> str:
    lines = [
        "# RQ12 v2 — Human source-review packet",
        "",
        f"Packet: `{packet['packet_id']}`",
        "",
        "Use the R2 identifier to match a row in the review workbook. Read the whole module. Do not run it.",
        "",
        "## Review assumptions (accept or dispute explicitly)",
        "",
    ]
    lines.extend(f"- {item}" for item in packet["context"]["assumptions"])
    lines.extend(["", "## Semantic references", ""])
    lines.extend(f"- <{url}>" for url in packet["context"]["semantic_sources"])
    lines.extend(
        [
            "",
            "## Pre-existing frozen policy references",
            "",
            "Cite the POL identifier plus a code-specific explanation for every out_of_scope decision. These excerpts are declarations, not observed AEGis results.",
            "",
        ]
    )
    for reference in packet["policy_references"]:
        lines.extend(
            [
                f"### {reference['citation_id']}",
                "",
                f"`{reference['path']}:{reference['first_line']}` — file SHA-256 `{reference['file_sha256']}`",
                "",
                "```python",
                reference["excerpt"],
                "```",
                "",
            ]
        )
    lines.extend(["## Samples", "", packet["blinding_limit"], ""])
    for sample in packet["samples"]:
        source = sample["source"]
        fence = "```"
        while fence in source:
            fence += "`"
        lines.extend(
            [
                f"### {sample['review_id']}",
                "",
                f"SHA-256: `{sample['source_sha256']}`",
                "",
                fence + "python",
                source.rstrip("\n"),
                fence,
                "",
            ]
        )
    return "\n".join(lines) + "\n"
