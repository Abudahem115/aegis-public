import shlex
import subprocess


def execute_command(v):
    subprocess.run('echo ' + shlex.quote(v), shell=True)


def handle_request():
    v, _unused = input(), 'literal'
    execute_command(v)


handle_request()
