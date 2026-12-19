"""Behaviour, not security: an ordinary name is still greeted the same way.

The Docker test image has no Flask and never installs packages, so the test
places a minimal stand-in for the two names app.py uses before importing it.
Plain `assert` on purpose; see docs/demo/repair-cwe78/tests/test_app.py.
"""

import sys
import types
import unittest


class _App:
    def __init__(self, name):
        self.name = name

    def route(self, path):
        return _Route(path)


class _Route:
    def __init__(self, path):
        self.path = path

    def __call__(self, handler):
        return handler


class _Request:
    args = {"name": "alice"}


stand_in = types.ModuleType("flask")
stand_in.Flask = _App
stand_in.request = _Request()
sys.modules.setdefault("flask", stand_in)

from app import greet  # noqa: E402


class GreetingBehaviourTests(unittest.TestCase):
    def test_an_ordinary_name_is_greeted(self):
        assert greet() == "<p>Hello alice</p>"
