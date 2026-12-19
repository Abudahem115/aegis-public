"""Compare file identity metadata."""

import os


def _same_file_identity(left: os.stat_result, right: os.stat_result) -> bool:
    """Compare stable file IDs and fail closed when the platform omits them."""

    if not left.st_ino or not right.st_ino:
        return False
    return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)
