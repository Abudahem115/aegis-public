from subprocess import run


def execute_command(v):
    run(['echo', v], shell=False)


def handle_request():
    v = input()
    execute_command(v)


handle_request()
