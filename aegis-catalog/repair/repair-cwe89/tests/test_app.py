"""Behaviour, not security: the right password still finds the user, a wrong one does not.

Plain `assert` and decorator mocks on purpose; see
docs/demo/repair-cwe78/tests/test_app.py.
"""

import unittest
from unittest import mock

from app import find_user


class LookupBehaviourTests(unittest.TestCase):
    @mock.patch("builtins.input", return_value="secret")
    def test_the_right_password_finds_the_user(self, _input):
        assert find_user() == [("alice",)]

    @mock.patch("builtins.input", return_value="wrong")
    def test_a_wrong_password_finds_nobody(self, _input):
        assert find_user() == []
