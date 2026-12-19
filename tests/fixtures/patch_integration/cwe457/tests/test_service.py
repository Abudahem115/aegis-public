import unittest

from service import render_enabled


class ServiceTests(unittest.TestCase):
    def test_cross_module_enabled_behavior_is_preserved(self) -> None:
        self.assertEqual("ENABLED", render_enabled())
