"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import os
import unittest

from app import read_config

SAMPLE = os.path.join(os.path.dirname(__file__), "sample.txt")


class Behaviour(unittest.TestCase):
    def test_the_file_is_read(self):
        assert read_config(SAMPLE) == "alice  \nbob"
