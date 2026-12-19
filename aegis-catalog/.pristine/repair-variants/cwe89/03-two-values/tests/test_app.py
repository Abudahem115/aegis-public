"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import unittest
from unittest import mock

from app import find_user


class Behaviour(unittest.TestCase):
    @mock.patch("builtins.input", side_effect=['secret', 'red'])
    def test_the_right_value_finds_the_user(self, _input):
        assert find_user() == [('alice',)]

    @mock.patch("builtins.input", side_effect=['secret', 'blue'])
    def test_a_wrong_value_finds_nobody(self, _input):
        assert find_user() == []
