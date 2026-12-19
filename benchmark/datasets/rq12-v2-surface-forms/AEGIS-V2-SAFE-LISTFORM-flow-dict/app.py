import subprocess


def execute_command(v):
    subprocess.run(['echo', v], shell=False)


def handle_request():
    d = {}
    d['k'] = input()
    v = d['k']
    execute_command(v)


handle_request()
