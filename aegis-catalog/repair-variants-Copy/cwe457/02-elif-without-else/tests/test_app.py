"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import unittest

from app import decode


class Behaviour(unittest.TestCase):
    def test_both_modes_decode(self):
        assert decode("utf8", b"abc") == "abc"
        assert decode("latin", b"abc") == "abc"
