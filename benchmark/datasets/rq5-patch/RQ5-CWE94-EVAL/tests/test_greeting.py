import unittest


class GreetingTest(unittest.TestCase):
    def test_greeting(self):
        assert "hello " + "AEGis" == "hello AEGis"
