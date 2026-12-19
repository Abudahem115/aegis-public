"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import unittest

from app import add_bonus


class Behaviour(unittest.TestCase):
    def test_an_ineligible_amount_is_unchanged(self):
        assert add_bonus(False, 5) == 5
