"""Verify a GitHub webhook delivery against its shared secret.

GitHub signs the exact request body with HMAC-SHA256 and sends
`X-Hub-Signature-256: sha256=<hex>`. The comparison is over the raw bytes as
received, never over re-serialized JSON: parsing and dumping again can change
whitespace or key order, and then a valid delivery fails, or worse, a check
written against the re-serialized form passes a body that was never signed.

A signature proves the body came from someone holding the secret and was not
changed afterwards. It proves nothing about whether the sender may act on this
repository; that is authorization, decided separately
(`decide_merge_gate`). Source: GitHub Docs, "Validating webhook deliveries".
"""

import hashlib
import hmac

_PREFIX = "sha256="


def verify_webhook_signature(secret: bytes, body: bytes, header: str | None) -> bool:
    """Return True only for a well-formed header whose digest matches the body."""

    if not secret or header is None or not header.startswith(_PREFIX):
        return False
    supplied = header[len(_PREFIX) :]
    if len(supplied) != hashlib.sha256().digest_size * 2:
        return False
    try:
        bytes.fromhex(supplied)
    except ValueError:
        return False
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, supplied.lower())
