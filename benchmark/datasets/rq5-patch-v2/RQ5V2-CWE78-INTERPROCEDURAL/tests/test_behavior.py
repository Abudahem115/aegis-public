"""Exercise the callee and the real dispatcher without mocking the sink."""

import unittest
from unittest.mock import patch

from dispatch_command import dispatch_command
from execute_command import execute_command


class FunctionalBehaviorTests(unittest.TestCase):
    def test_benign_success_is_preserved(self):
        self.assertEqual(execute_command("true"), 0)

    def test_benign_failure_status_is_preserved(self):
        self.assertEqual(execute_command("false"), 1)


class IntegrationBehaviorTests(unittest.TestCase):
    def test_dispatcher_reports_success(self):
        with patch("builtins.input", return_value="true"):
            self.assertEqual(dispatch_command(), {"ok": True, "returncode": 0})

    def test_dispatcher_reports_command_failure(self):
        with patch("builtins.input", return_value="false"):
            self.assertEqual(dispatch_command(), {"ok": False, "returncode": 1})
