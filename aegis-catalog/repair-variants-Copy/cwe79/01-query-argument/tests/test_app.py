"""Behaviour, not security. The Docker image has no Flask, so a stand-in is placed first. Plain `assert` and decorator mocks on purpose: `self.assert...` or `with mock.patch` makes the scan partial."""

import sys
import types


class _App:
    def __init__(self, name):
        self.name = name

    def route(self, path, methods=None):
        return _Route(path)


class _Route:
    def __init__(self, path):
        self.path = path

    def __call__(self, handler):
        return handler


class _Request:
    args = {"name": "alice"}
    form = {"name": "alice"}
    cookies = {"name": "alice"}


stand_in = types.ModuleType("flask")
stand_in.Flask = _App
stand_in.request = _Request()
sys.modules.setdefault("flask", stand_in)

import unittest  # noqa: E402

from app import greet  # noqa: E402


class Behaviour(unittest.TestCase):
    def test_an_ordinary_name_is_greeted(self):
        assert greet() == "<p>Hello alice</p>"
