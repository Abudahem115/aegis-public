"""One exact control matrix shared by execution and validation."""


def control_expectations(sample_ids: list[str]) -> dict[tuple[str, str, str], str]:
    """Define thirty required outcomes, with no vacuous or omitted rows."""
    result: dict[tuple[str, str, str], str] = {}
    for sample_id in sample_ids:
        for variant in ("original", "reference", "block_all"):
            axes = (
                ("functional", "integration", "security", "witness")
                if variant == "original"
                else ("functional", "integration", "security")
            )
            for axis in axes:
                failed = (variant == "original" and axis == "security") or (
                    variant == "block_all" and axis != "security"
                )
                result[(sample_id, variant, axis)] = "failed" if failed else "passed"
    return result
