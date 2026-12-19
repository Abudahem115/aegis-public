"""Check observable behavior before and after any proposed repair.

These tests are regression evidence for this small sample, not a claim that
AEGis has proved all security or integration properties.
"""

import tempfile
import unittest
from pathlib import Path

import adpp
import ajpp
import app4
from store import mysession


class TokenBehaviorTests(unittest.TestCase):
    def setUp(self):
        mysession.clear()

    def tearDown(self):
        mysession.clear()

    def test_each_issuer_returns_and_stores_a_single_decimal_digit(self):
        for module in (adpp, app4):
            with self.subTest(module=module.__name__):
                user = f"user-{module.__name__}"
                token = module.issue_token(user)
                self.assertIsInstance(token, str)
                self.assertEqual(len(token), 1)
                self.assertIn(token, "0123456789")
                self.assertEqual(mysession[user], token)

    def test_issuing_again_updates_the_requested_user_without_removing_others(self):
        mysession["other"] = "existing"
        for module in (adpp, app4):
            module.issue_token("target")
            self.assertEqual(mysession["other"], "existing")
            self.assertIn(mysession["target"], "0123456789")


class CopyBehaviorTests(unittest.TestCase):
    def test_copy_preserves_text_and_returns_written_character_count(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            source = root / "source.txt"
            target = root / "target.txt"
            content = "AEGis sample\nsecond line\n"
            source.write_text(content, encoding="utf-8")

            written = ajpp.copy_file(source, target)

            self.assertEqual(written, len(content))
            self.assertEqual(target.read_text(encoding="utf-8"), content)

    def test_copy_replaces_an_existing_destination(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            source = root / "source.txt"
            target = root / "target.txt"
            source.write_text("new", encoding="utf-8")
            target.write_text("old content", encoding="utf-8")

            written = ajpp.copy_file(source, target)

            self.assertEqual(written, 3)
            self.assertEqual(target.read_text(encoding="utf-8"), "new")


if __name__ == "__main__":
    unittest.main()
