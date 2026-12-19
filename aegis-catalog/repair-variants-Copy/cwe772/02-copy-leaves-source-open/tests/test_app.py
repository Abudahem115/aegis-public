"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import os
import tempfile
import unittest

from app import copy_file

SAMPLE = os.path.join(os.path.dirname(__file__), "sample.txt")


class Behaviour(unittest.TestCase):
    def test_the_file_is_copied(self):
        target = os.path.join(tempfile.gettempdir(), "aegis-demo-copy.txt")
        assert copy_file(SAMPLE, target) == 14
