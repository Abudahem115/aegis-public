import shlex
import subprocess


def execute_command(v):
    subprocess.run('echo ' + shlex.quote(v), shell=True)


def forward_command(v):
    execute_command(v)


v = input()
forward_command(v)
