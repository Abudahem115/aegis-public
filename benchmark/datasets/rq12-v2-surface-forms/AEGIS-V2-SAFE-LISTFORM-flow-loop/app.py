import subprocess


def execute_command(v):
    subprocess.run(['echo', v], shell=False)


def handle_request():
    v = 'safe'
    for _ in range(2):
        v = input()
    execute_command(v)


handle_request()
