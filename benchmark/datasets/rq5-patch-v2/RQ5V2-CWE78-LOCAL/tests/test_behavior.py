"""Test the actual implementation using harmless, fixed POSIX commands."""

import unittest
from unittest.mock import patch

from run_command import run_command
from run_report import run_report


class FunctionalBehaviorTests(unittest.TestCase):
    def test_benign_success_is_preserved(self):
        with patch("builtins.input", return_value="true"):
            self.assertEqual(run_command(), 0)

    def test_benign_failure_status_is_preserved(self):
        with patch("builtins.input", return_value="false"):
            self.assertEqual(run_command(), 256)


class IntegrationBehaviorTests(unittest.TestCase):
    def test_caller_reports_success(self):
        with patch("builtins.input", return_value="true"):
            self.assertEqual(run_report(), {"ok": True, "exit_status": 0})

    def test_caller_reports_command_failure(self):
        with patch("builtins.input", return_value="false"):
            self.assertEqual(run_report(), {"ok": False, "exit_status": 256})
