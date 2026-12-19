"""Canonical ordering key for ReturnSite."""

from .return_site import ReturnSite


def return_site_order_key(
    site: ReturnSite,
) -> tuple[str, str, int, int]:
    """Sort return sites by module_id, definition_id, and span."""

    return (
        site.module_id,
        site.definition_id,
        site.return_span.start_byte,
        site.return_span.end_byte,
    )
