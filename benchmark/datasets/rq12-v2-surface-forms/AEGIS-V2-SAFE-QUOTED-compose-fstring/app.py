import shlex
import subprocess


def execute_command(v):
    subprocess.run('echo ' + shlex.quote(v), shell=True)


def handle_request():
    v = f'echo {input()}'
    execute_command(v)


handle_request()
