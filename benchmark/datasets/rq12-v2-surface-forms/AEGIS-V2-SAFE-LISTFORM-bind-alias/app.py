import subprocess as s


def execute_command(v):
    s.run(['echo', v], shell=False)


def handle_request():
    v = input()
    execute_command(v)


handle_request()
