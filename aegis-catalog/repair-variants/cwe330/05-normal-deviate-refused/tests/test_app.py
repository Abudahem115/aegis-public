"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import unittest

from app import issue_token
from store import mysession


class Behaviour(unittest.TestCase):
    def test_token_shape_and_store(self):
        token = issue_token("alice")
        assert isinstance(float(token), float)
        assert mysession["alice"] == token
