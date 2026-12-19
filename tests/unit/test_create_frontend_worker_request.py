"""Protocol-level bounds for the --exclude worker request field."""

import json
import unittest

from core_engine.parsers import LanguageId
from local.cli.pipeline_stage import PipelineStage
from local.sandbox.constants import MAX_EXCLUDED_DIR_ENTRIES
from local.sandbox.create_frontend_worker_request import (
    create_frontend_worker_request,
)


def _request(excluded_dirs: tuple[str, ...] = ()) -> str:
    return create_frontend_worker_request(
        "C:\\project",
        LanguageId.PYTHON,
        PipelineStage.VERIFICATION,
        "scan",
        0,
        1_073_741_824,
        60,
        "C:\\cache",
        excluded_dirs,
    )


class CreateFrontendWorkerRequestExcludeTests(unittest.TestCase):
    def test_excluded_dirs_is_present_and_ordered_as_given(self) -> None:
        request = json.loads(_request(("vendored", "fixtures")))

        self.assertEqual(request["excluded_dirs"], ["vendored", "fixtures"])

    def test_default_is_an_empty_list_not_a_missing_key(self) -> None:
        request = json.loads(_request())

        self.assertEqual(request["excluded_dirs"], [])
        self.assertEqual(request["parse_cache_root"], "C:\\cache")

    def test_too_many_entries_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            _request(tuple(f"dir{i}" for i in range(MAX_EXCLUDED_DIR_ENTRIES + 1)))

    def test_empty_entry_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            _request(("",))

    def test_null_byte_entry_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            _request(("bad\x00name",))


if __name__ == "__main__":
    unittest.main()
