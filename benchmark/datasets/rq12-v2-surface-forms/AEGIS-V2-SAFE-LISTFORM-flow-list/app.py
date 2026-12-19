import subprocess


def execute_command(v):
    subprocess.run(['echo', v], shell=False)


def handle_request():
    h = [input()]
    v = h[0]
    execute_command(v)


handle_request()
