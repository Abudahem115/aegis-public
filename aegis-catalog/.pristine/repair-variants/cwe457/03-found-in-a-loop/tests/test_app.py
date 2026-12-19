"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import unittest

from app import find_admin


class Behaviour(unittest.TestCase):
    def test_the_admin_is_found(self):
        assert find_admin(["bob", "alice"], "alice") == "alice"
