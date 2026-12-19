"""Protect the original plan/registration and separately retained later plan."""

from pathlib import Path
from typing import Any

from .check_anchored_file_bytes import check_anchored_file_bytes
from .retained_v2_registration_documents import RETAINED_V2_REGISTRATION_DOCUMENTS


def check_retained_v2_registration_documents(
    root: Path, pin: dict[str, Any]
) -> list[str]:
    """Ignore mutable pin overrides; these anchors describe retained history."""

    return check_anchored_file_bytes(
        root, RETAINED_V2_REGISTRATION_DOCUMENTS, "retained v2 registration document"
    )
