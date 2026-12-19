import shlex
import subprocess


def handle_request():
    v = input()
    subprocess.run('echo ' + shlex.quote(v), shell=True)


handle_request()
