"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import os
import unittest

from app import first_line

SAMPLE = os.path.join(os.path.dirname(__file__), "sample.txt")


class Behaviour(unittest.TestCase):
    def test_the_first_line_is_read(self):
        assert first_line(SAMPLE) == "alice"

    def test_no_path_reads_nothing(self):
        assert first_line("") == ""
