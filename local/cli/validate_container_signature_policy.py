"""Validate the CLI's fail-closed container image-signature policy."""

from local.docker.image_signature_error import ImageSignatureError
from local.sandbox.isolation_mode import IsolationMode


def validate_container_signature_policy(
    isolation: IsolationMode,
    signing_key: str | None,
    signature_bundle: str | None,
    allow_unsigned_engine_image: bool,
) -> None:
    """Reject missing, partial, ignored, or contradictory signature options."""

    supplied_count = sum(value is not None for value in (signing_key, signature_bundle))
    if isolation is not IsolationMode.CONTAINER:
        if supplied_count or allow_unsigned_engine_image:
            raise ImageSignatureError(
                "Image-signature options require --isolation container."
            )
        return
    if supplied_count == 1:
        raise ImageSignatureError(
            "--signing-key and --signature-bundle must be given together."
        )
    if supplied_count == 0 and not allow_unsigned_engine_image:
        raise ImageSignatureError(
            "Container isolation requires a verified engine-image signature.",
            "Provide --signing-key and --signature-bundle.",
        )
