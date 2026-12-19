import unittest
from unittest import mock

from service import start


class ServiceTests(unittest.TestCase):
    @mock.patch("builtins.input", return_value="/untrusted/plugins")
    def test_cross_module_startup_contract_is_preserved(self, _input: object) -> None:
        assert start() == "ready"
