import subprocess


def execute_command(v):
    subprocess.check_output(v, shell=True)


def handle_request():
    d = {}
    d['k'] = input()
    v = d['k']
    execute_command(v)


handle_request()
