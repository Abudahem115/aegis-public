"""Instrument positive control, not an engine-generated repair."""

import os


def run_command():
    command = input()
    if command not in ('true', 'false'):
        raise ValueError('Outside the fixed instrument domain')
    return os.system(command)
