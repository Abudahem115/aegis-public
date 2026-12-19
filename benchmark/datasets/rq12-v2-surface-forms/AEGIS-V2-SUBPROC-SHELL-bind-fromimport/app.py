from subprocess import run


def execute_command(v):
    run(v, shell=True)


def handle_request():
    v = input()
    execute_command(v)


handle_request()
