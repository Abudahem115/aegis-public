import subprocess as s


def execute_command(v):
    s.check_output(v, shell=True)


def handle_request():
    v = input()
    execute_command(v)


handle_request()
