"""Skip marker for tests that require the retained legacy pilot engine.

These tests reproduce the immutable pilot and RQ5 protocols whose recorded
candidate is ``benchmark.pilot_candidate.PILOT_CANDIDATE``.  A later release
must not rewrite those identities merely to make the old protocol target the
new image.  Run them only when the working engine bytes are that retained
pilot; new candidates have their own release and measurement gates.

The historical name remains as a compatibility import for the four test
modules that use it.
"""

import unittest
from pathlib import Path

from benchmark.engine_content_hash import engine_content_hash
from benchmark.pilot_candidate import PILOT_CANDIDATE

_ROOT = Path(__file__).resolve().parents[2]
_DIGEST, _FILE_COUNT = engine_content_hash(str(_ROOT))
_IS_LEGACY_PILOT = (
    PILOT_CANDIDATE.engine_content_sha256 == _DIGEST
    and PILOT_CANDIDATE.engine_file_count == _FILE_COUNT
)

frozen_engine_only = unittest.skipIf(
    not _IS_LEGACY_PILOT,
    "requires the retained legacy signed pilot engine; the current engine has "
    "different bytes and must use its own release/measurement gates",
)
