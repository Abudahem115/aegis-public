import subprocess


def execute_command(v):
    subprocess.run(['echo', v], shell=False)


def handle_request():
    v = ' '.join(['echo', input()])
    execute_command(v)


handle_request()
