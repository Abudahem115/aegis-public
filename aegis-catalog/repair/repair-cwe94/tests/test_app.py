"""Behaviour the repair must preserve: the calculator returns the answer."""

import unittest
from unittest import mock

from app import calc


class CalcBehaviourTests(unittest.TestCase):
    @mock.patch("builtins.input", return_value="1 + 2")
    def test_it_calculates(self, _input):
        assert calc() == "3"
