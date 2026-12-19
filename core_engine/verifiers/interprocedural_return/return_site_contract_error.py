from ...parsers import SourceSpan
from ...parsers.source_span_is_within import source_span_is_within
from .return_site import ReturnSite
from .return_site_id import return_site_id


def return_site_contract_error(
    site: ReturnSite,
) -> str | None:
    """Validate that ReturnSite obeys contract and digest rules."""

    if not isinstance(site.site_id, str) or not site.site_id:
        return "ReturnSite site_id must be a non-empty string."
    if not isinstance(site.module_id, str) or not site.module_id:
        return "ReturnSite module_id must be a non-empty string."
    if not isinstance(site.definition_id, str) or not site.definition_id:
        return "ReturnSite definition_id must be a non-empty string."
    if not isinstance(site.source_sha256, str) or len(site.source_sha256) != 64:
        return "ReturnSite source_sha256 must be a valid 64-char SHA-256 hex string."
    if not isinstance(site.return_span, SourceSpan):
        return "ReturnSite return_span must be a SourceSpan."
    if site.expression_span is not None:
        if not isinstance(site.expression_span, SourceSpan):
            return "ReturnSite expression_span must be a SourceSpan or None."
        if not source_span_is_within(site.expression_span, site.return_span):
            return "ReturnSite expression_span must be contained within return_span."
    expected_id = return_site_id(
        site.module_id,
        site.definition_id,
        site.source_sha256,
        site.return_span,
    )
    if site.site_id != expected_id:
        return (
            f"ReturnSite site_id does not match computed digest: "
            f"expected {expected_id!r}, got {site.site_id!r}."
        )
    return None
