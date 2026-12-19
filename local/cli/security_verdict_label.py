"""Pure color/text rendering for one report's security_verdict value."""


def security_verdict_label(
    security_verdict: str,
    bold: str,
    green: str,
    yellow: str,
    red: str,
    reset: str,
) -> str:
    """Return a bracketed, colored label for a report's coverage verdict."""

    if security_verdict == "findings_detected":
        return f"{bold}{red}[FINDINGS DETECTED]{reset}"
    if security_verdict == "no_findings_detected":
        return f"{bold}{green}[NO FINDINGS DETECTED]{reset}"
    if security_verdict == "inconclusive":
        return f"{bold}{yellow}[INCONCLUSIVE]{reset}"
    return f"{bold}{yellow}[NOT AVAILABLE]{reset}"
