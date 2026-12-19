import subprocess


def execute_command(v):
    subprocess.check_output(v, shell=True)


def handle_request():
    v = 'safe'
    try:
        v = input()
    except EOFError:
        v = 'safe'
    execute_command(v)


handle_request()
