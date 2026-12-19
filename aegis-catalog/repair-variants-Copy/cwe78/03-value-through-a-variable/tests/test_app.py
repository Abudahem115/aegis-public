"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import unittest
from unittest import mock

from app import listing


class Behaviour(unittest.TestCase):
    @mock.patch("os.system", return_value=0)
    @mock.patch("builtins.input", return_value="/var")
    def test_same_command(self, _input, system):
        assert listing() == "listed"
        assert system.call_args == mock.call("/bin/ls -l /var")
