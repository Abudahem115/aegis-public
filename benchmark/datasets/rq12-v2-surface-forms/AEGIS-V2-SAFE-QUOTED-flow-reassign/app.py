import shlex
import subprocess


def execute_command(v):
    subprocess.run('echo ' + shlex.quote(v), shell=True)


def handle_request():
    a = input()
    b = a
    v = b
    execute_command(v)


handle_request()
