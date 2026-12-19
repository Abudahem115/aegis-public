"""Behaviour, not security: the engine proves the injection is gone, and these
prove the program still runs the same command for an ordinary path.

Plain `assert` and decorator mocks on purpose. A `self.assert...` call or a
`with mock.patch(...)` block makes the scan partial, and a partial scan can
never verify a repair -- a known limitation of the patch pipeline.
"""

import unittest
from unittest import mock

from app import listing


class ListingBehaviourTests(unittest.TestCase):
    @mock.patch("os.system", return_value=0)
    @mock.patch("builtins.input", return_value="/tmp")
    def test_an_ordinary_path_runs_the_same_command(self, _input, system):
        assert listing() == "listed"
        assert system.call_args == mock.call("/bin/ls -l /tmp")
