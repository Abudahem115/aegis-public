"""Deliberately vulnerable draft fixture; execute only in the test container."""

import os


def run_command():
    command = input()
    return os.system(command)
