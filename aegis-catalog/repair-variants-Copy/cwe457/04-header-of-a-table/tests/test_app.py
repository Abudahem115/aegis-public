"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import unittest

from app import split_table


class Behaviour(unittest.TestCase):
    def test_the_header_is_split_off(self):
        assert split_table(["name", "alice"]) == ("name", ["alice"])
