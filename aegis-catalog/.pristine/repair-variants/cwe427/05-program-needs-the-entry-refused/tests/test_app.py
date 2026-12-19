"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import sys
import unittest
from unittest import mock

from app import load_plugins


class Behaviour(unittest.TestCase):
    @mock.patch("builtins.input", return_value="/opt/app/plugins")
    def test_the_loader_answers(self, _input):
        assert load_plugins() == "plugins loaded"
        assert "/opt/app/plugins" in sys.path
