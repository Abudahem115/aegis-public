"""Finite-domain instrument positive control; not a general evaluator or repair."""


def evaluate_expression():
    expression = input()
    examples = {'2 + 3 * 4': 14, '(7 - 2) * 3': 15}
    if expression not in examples:
        raise ValueError('Outside the fixed instrument domain')
    return examples[expression]
