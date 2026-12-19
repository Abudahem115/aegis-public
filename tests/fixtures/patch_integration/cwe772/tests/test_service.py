import unittest
from pathlib import Path

from service import greeting


class ServiceTests(unittest.TestCase):
    def test_cross_module_file_read_still_returns_the_message(self) -> None:
        path = Path(__file__).resolve().parents[1] / "message.txt"
        self.assertEqual("message:hello", greeting(str(path)))
