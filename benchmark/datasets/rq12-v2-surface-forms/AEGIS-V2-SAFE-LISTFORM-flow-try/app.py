import subprocess


def execute_command(v):
    subprocess.run(['echo', v], shell=False)


def handle_request():
    v = 'safe'
    try:
        v = input()
    except EOFError:
        v = 'safe'
    execute_command(v)


handle_request()
