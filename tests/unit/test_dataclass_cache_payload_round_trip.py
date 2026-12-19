"""Round-trip proof for the generic parse-cache (de)serializer."""

import hashlib
import json
import unittest
from typing import Any, cast

from core_engine.parsers.ir import ParsedModule
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from local.cache.cache_payload_shape_error import CachePayloadShapeError
from local.cache.cache_payload_to_dataclass import cache_payload_to_dataclass
from local.cache.dataclass_to_cache_payload import dataclass_to_cache_payload

_SOURCE = (
    b"import os\n"
    b"import shlex as sh\n\n"
    b"class Runner:\n"
    b"    def run(self, command):\n"
    b"        cleaned = sh.quote(command)\n"
    b"        os.system(cleaned)\n"
    b"        items = [x for x in range(cleaned)]\n"
    b"        return items\n"
)


def _real_parsed_module() -> ParsedModule:
    snapshot = FileSnapshot(
        path="runner.py",
        content=_SOURCE,
        size_bytes=len(_SOURCE),
        non_empty_line_count=sum(bool(line.strip()) for line in _SOURCE.splitlines()),
        sha256=hashlib.sha256(_SOURCE).hexdigest(),
    )
    return PythonLanguagePlugin().parse(snapshot)


def _real_json_round_tripped_payload() -> dict[str, Any]:
    payload = dataclass_to_cache_payload(_real_parsed_module())
    decoded = json.loads(json.dumps(payload))
    assert isinstance(decoded, dict)
    return cast("dict[str, Any]", decoded)


class DataclassCachePayloadRoundTripTests(unittest.TestCase):
    def test_real_parsed_module_survives_a_full_json_round_trip(self) -> None:
        original = _real_parsed_module()

        encoded = json.dumps(dataclass_to_cache_payload(original))
        reconstructed = cache_payload_to_dataclass(json.loads(encoded), ParsedModule)

        self.assertEqual(original, reconstructed)
        self.assertIsInstance(reconstructed, ParsedModule)
        assert isinstance(reconstructed, ParsedModule)
        self.assertTrue(reconstructed.calls)
        self.assertTrue(reconstructed.imports)
        self.assertTrue(reconstructed.definitions)

    def test_wrong_type_tag_is_rejected(self) -> None:
        payload = _real_json_round_tripped_payload()
        payload["__type__"] = "SomethingElse"

        with self.assertRaises(CachePayloadShapeError):
            cache_payload_to_dataclass(payload, ParsedModule)

    def test_missing_field_is_rejected(self) -> None:
        payload = _real_json_round_tripped_payload()
        del payload["fields"]["encoding"]

        with self.assertRaises(CachePayloadShapeError):
            cache_payload_to_dataclass(payload, ParsedModule)

    def test_extra_field_is_rejected(self) -> None:
        payload = _real_json_round_tripped_payload()
        payload["fields"]["not_a_real_field"] = "x"

        with self.assertRaises(CachePayloadShapeError):
            cache_payload_to_dataclass(payload, ParsedModule)

    def test_wrong_element_type_in_a_tuple_is_rejected(self) -> None:
        payload = _real_json_round_tripped_payload()
        payload["fields"]["imports"] = ["not-an-import-reference"]

        with self.assertRaises(CachePayloadShapeError):
            cache_payload_to_dataclass(payload, ParsedModule)

    def test_truncated_list_where_a_dict_is_expected_is_rejected(self) -> None:
        payload = _real_json_round_tripped_payload()
        payload["fields"]["span"] = []

        with self.assertRaises(CachePayloadShapeError):
            cache_payload_to_dataclass(payload, ParsedModule)

    def test_unknown_enum_value_is_rejected(self) -> None:
        payload = _real_json_round_tripped_payload()
        payload["fields"]["language_id"]["value"] = "not-a-real-language"

        with self.assertRaises(CachePayloadShapeError):
            cache_payload_to_dataclass(payload, ParsedModule)


if __name__ == "__main__":
    unittest.main()
