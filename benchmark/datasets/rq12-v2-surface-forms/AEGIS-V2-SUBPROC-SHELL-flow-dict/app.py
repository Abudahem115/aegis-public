import subprocess


def execute_command(v):
    subprocess.run(v, shell=True)


def handle_request():
    d = {}
    d['k'] = input()
    v = d['k']
    execute_command(v)


handle_request()
