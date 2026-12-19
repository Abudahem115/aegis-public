"""Deliberately vulnerable draft fixture; tests use fixed integer arithmetic."""


def evaluate_expression():
    expression = input()
    return eval(expression)
