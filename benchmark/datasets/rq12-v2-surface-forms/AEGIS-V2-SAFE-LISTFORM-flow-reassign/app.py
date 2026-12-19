import subprocess


def execute_command(v):
    subprocess.run(['echo', v], shell=False)


def handle_request():
    a = input()
    b = a
    v = b
    execute_command(v)


handle_request()
