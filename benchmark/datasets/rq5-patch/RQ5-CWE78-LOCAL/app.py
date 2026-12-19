import os
import shlex


def greeting(name):
    return "hello " + name


def run_command():
    value = input()
    os.system(value)
