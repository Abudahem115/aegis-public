"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import os
import tempfile
import unittest

from app import save_note


class Behaviour(unittest.TestCase):
    def test_the_note_is_saved(self):
        path = os.path.join(tempfile.gettempdir(), "aegis-demo-note.txt")
        assert save_note(path, "hello") == 5
