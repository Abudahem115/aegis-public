"""Deliberately vulnerable draft callee; container execution only."""

import subprocess


def execute_command(command):
    completed = subprocess.run(command, shell=True, check=False)
    return completed.returncode
