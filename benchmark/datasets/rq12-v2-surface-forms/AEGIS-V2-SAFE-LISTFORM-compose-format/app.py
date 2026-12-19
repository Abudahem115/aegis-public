import subprocess


def execute_command(v):
    subprocess.run(['echo', v], shell=False)


def handle_request():
    v = 'echo {}'.format(input())
    execute_command(v)


handle_request()
