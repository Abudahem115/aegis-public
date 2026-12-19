"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import unittest
from unittest import mock

from app import listing


class Behaviour(unittest.TestCase):
    @mock.patch("os.system", return_value=0)
    @mock.patch("builtins.input", return_value="/tmp/cache")
    def test_the_command_still_runs(self, _input, system):
        assert listing() == "removed"
        assert system.call_args == mock.call("rm -rf /tmp/cache")
