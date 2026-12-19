"""Instrument positive control, not an engine-generated repair."""

import subprocess


def execute_command(command):
    if command not in ('true', 'false'):
        raise ValueError('Outside the fixed instrument domain')
    return subprocess.run(command, shell=True, check=False).returncode
