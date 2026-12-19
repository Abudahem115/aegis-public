import subprocess


def execute_command(v):
    subprocess.run(v, shell=True)


def handle_request():
    v = ' '.join(['echo', input()])
    execute_command(v)


handle_request()
