"""Write-then-read proof for the on-disk parse-cache entry storage."""

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core_engine.parsers import LanguageId
from core_engine.parsers.languages.python import PythonLanguagePlugin
from core_engine.validation import FileSnapshot
from local.cache.constants import MAX_PARSE_CACHE_ENTRY_BYTES
from local.cache.current_parser_identity_digest import current_parser_identity_digest
from local.cache.parse_cache_entry_path import parse_cache_entry_path
from local.cache.parser_identity_digest import parser_identity_digest
from local.cache.read_parse_cache_entry import read_parse_cache_entry
from local.cache.write_parse_cache_entry import write_parse_cache_entry

_SOURCE = b"import os\ndef run():\n    os.system(input())\n"


def _snapshot() -> FileSnapshot:
    return FileSnapshot(
        path="run.py",
        content=_SOURCE,
        size_bytes=len(_SOURCE),
        non_empty_line_count=sum(bool(line.strip()) for line in _SOURCE.splitlines()),
        sha256=hashlib.sha256(_SOURCE).hexdigest(),
    )


class ParseCacheEntryTests(unittest.TestCase):
    def test_write_then_read_returns_the_same_module(self) -> None:
        plugin = PythonLanguagePlugin()
        snapshot = _snapshot()
        module = plugin.parse(snapshot)
        digest = current_parser_identity_digest(plugin)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_parse_cache_entry(module, digest, cache_root=root)
            result = read_parse_cache_entry(
                snapshot.sha256,
                digest,
                LanguageId.PYTHON,
                snapshot.path,
                snapshot.size_bytes,
                cache_root=root,
            )

        self.assertEqual(result, module)

    def test_missing_entry_is_a_plain_miss(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = read_parse_cache_entry(
                "0" * 64, "1" * 64, LanguageId.PYTHON, "x.py", 0,
                cache_root=Path(directory),
            )

        self.assertIsNone(result)

    def test_mismatched_expected_sha256_is_a_miss(self) -> None:
        plugin = PythonLanguagePlugin()
        snapshot = _snapshot()
        module = plugin.parse(snapshot)
        digest = current_parser_identity_digest(plugin)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_parse_cache_entry(module, digest, cache_root=root)
            result = read_parse_cache_entry(
                snapshot.sha256,
                digest,
                LanguageId.PYTHON,
                snapshot.path,
                snapshot.size_bytes + 1,
                cache_root=root,
            )

        self.assertIsNone(result)

    def test_mismatched_parser_identity_is_a_miss(self) -> None:
        plugin = PythonLanguagePlugin()
        snapshot = _snapshot()
        module = plugin.parse(snapshot)
        digest = current_parser_identity_digest(plugin)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_parse_cache_entry(module, digest, cache_root=root)
            result = read_parse_cache_entry(
                snapshot.sha256,
                "f" * 64,
                LanguageId.PYTHON,
                snapshot.path,
                snapshot.size_bytes,
                cache_root=root,
            )

        self.assertIsNone(result)

    def test_corrupted_entry_on_disk_is_a_miss_not_a_crash(self) -> None:
        plugin = PythonLanguagePlugin()
        snapshot = _snapshot()
        digest = current_parser_identity_digest(plugin)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry_path = parse_cache_entry_path(root, digest, snapshot.sha256)
            entry_path.parent.mkdir(parents=True)
            entry_path.write_bytes(b"{not valid json")
            result = read_parse_cache_entry(
                snapshot.sha256,
                digest,
                LanguageId.PYTHON,
                snapshot.path,
                snapshot.size_bytes,
                cache_root=root,
            )

        self.assertIsNone(result)

    def test_oversized_entry_is_rejected(self) -> None:
        plugin = PythonLanguagePlugin()
        snapshot = _snapshot()
        digest = current_parser_identity_digest(plugin)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry_path = parse_cache_entry_path(root, digest, snapshot.sha256)
            entry_path.parent.mkdir(parents=True)
            entry_path.write_bytes(b"0" * (MAX_PARSE_CACHE_ENTRY_BYTES + 1))
            result = read_parse_cache_entry(
                snapshot.sha256,
                digest,
                LanguageId.PYTHON,
                snapshot.path,
                snapshot.size_bytes,
                cache_root=root,
            )

        self.assertIsNone(result)

    def test_oversized_serialized_entry_is_not_written(self) -> None:
        plugin = PythonLanguagePlugin()
        snapshot = _snapshot()
        module = plugin.parse(snapshot)
        digest = current_parser_identity_digest(plugin)

        with tempfile.TemporaryDirectory() as directory, patch(
            "local.cache.write_parse_cache_entry.MAX_PARSE_CACHE_ENTRY_BYTES",
            1,
        ):
            root = Path(directory)
            write_parse_cache_entry(module, digest, cache_root=root)
            entry_path = parse_cache_entry_path(root, digest, snapshot.sha256)
            entry_exists = entry_path.exists()

        self.assertFalse(entry_exists)

    def test_excessive_json_nesting_is_a_miss_not_a_crash(self) -> None:
        plugin = PythonLanguagePlugin()
        snapshot = _snapshot()
        digest = current_parser_identity_digest(plugin)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry_path = parse_cache_entry_path(root, digest, snapshot.sha256)
            entry_path.parent.mkdir(parents=True)
            entry_path.write_bytes(b"[" * 1_100 + b"0" + b"]" * 1_100)
            result = read_parse_cache_entry(
                snapshot.sha256,
                digest,
                LanguageId.PYTHON,
                snapshot.path,
                snapshot.size_bytes,
                cache_root=root,
            )

        self.assertIsNone(result)

    def test_cache_root_resolution_failure_is_nonfatal(self) -> None:
        plugin = PythonLanguagePlugin()
        snapshot = _snapshot()
        module = plugin.parse(snapshot)
        digest = current_parser_identity_digest(plugin)

        with (
            patch(
                "local.cache.read_parse_cache_entry.local_cache_root",
                side_effect=OSError("unavailable"),
            ),
            patch(
                "local.cache.write_parse_cache_entry.local_cache_root",
                side_effect=OSError("unavailable"),
            ),
        ):
            result = read_parse_cache_entry(
                snapshot.sha256,
                digest,
                LanguageId.PYTHON,
                snapshot.path,
                snapshot.size_bytes,
            )
            write_parse_cache_entry(module, digest)

        self.assertIsNone(result)

    def test_identity_digest_changes_with_cache_implementation_version(self) -> None:
        arguments = ("tree-sitter", "1", "python", "1", 15, "ir/1")
        first = parser_identity_digest(*arguments)
        with patch(
            "local.cache.parser_identity_digest.PARSE_CACHE_IMPLEMENTATION_VERSION",
            "aegis.local.parse-cache-implementation/next",
        ):
            second = parser_identity_digest(*arguments)

        self.assertNotEqual(first, second)


if __name__ == "__main__":
    unittest.main()
