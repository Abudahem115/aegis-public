import shlex
import subprocess


def execute_command(v):
    subprocess.run('echo ' + shlex.quote(v), shell=True)


def handle_request():
    h = [input()]
    v = h[0]
    execute_command(v)


handle_request()
