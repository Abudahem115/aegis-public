"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import unittest
from unittest import mock

from app import listing


class Behaviour(unittest.TestCase):
    @mock.patch("subprocess.run")
    @mock.patch("builtins.input", return_value="/tmp")
    def test_same_command(self, _input, run):
        assert listing() == "listed"
        assert run.call_args == mock.call("/bin/ls -l /tmp", shell=True)
