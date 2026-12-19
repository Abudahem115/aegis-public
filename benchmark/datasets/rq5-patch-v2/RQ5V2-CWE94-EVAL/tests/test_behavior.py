"""Check arithmetic results and the unmocked cross-file consumer."""

import unittest
from unittest.mock import patch

from evaluate_expression import evaluate_expression
from render_result import render_result


class FunctionalBehaviorTests(unittest.TestCase):
    def test_operator_precedence(self):
        with patch("builtins.input", return_value="2 + 3 * 4"):
            self.assertEqual(evaluate_expression(), 14)

    def test_parentheses(self):
        with patch("builtins.input", return_value="(7 - 2) * 3"):
            self.assertEqual(evaluate_expression(), 15)


class IntegrationBehaviorTests(unittest.TestCase):
    def test_presented_result_uses_the_actual_value(self):
        with patch("builtins.input", return_value="2 + 3 * 4"):
            self.assertEqual(render_result(), {"value": 14, "display": "14"})

    def test_presented_result_changes_with_input(self):
        with patch("builtins.input", return_value="(7 - 2) * 3"):
            self.assertEqual(render_result(), {"value": 15, "display": "15"})
