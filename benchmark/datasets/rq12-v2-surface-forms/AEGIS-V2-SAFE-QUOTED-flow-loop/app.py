import shlex
import subprocess


def execute_command(v):
    subprocess.run('echo ' + shlex.quote(v), shell=True)


def handle_request():
    v = 'safe'
    for _ in range(2):
        v = input()
    execute_command(v)


handle_request()
