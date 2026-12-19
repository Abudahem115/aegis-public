"""Behaviour, not security. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import unittest
from unittest import mock

from app import fetch_banner


class Behaviour(unittest.TestCase):
    @mock.patch("socket.socket")
    def test_the_banner_is_read(self, factory):
        factory.return_value.recv.return_value = b"HTTP/1.1 200"
        assert fetch_banner("example.com") == b"HTTP/1.1 200"
