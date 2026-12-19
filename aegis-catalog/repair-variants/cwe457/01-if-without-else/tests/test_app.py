"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import unittest

from app import discount


class Behaviour(unittest.TestCase):
    def test_a_member_gets_the_discount(self):
        assert discount(True, 200) == 180
