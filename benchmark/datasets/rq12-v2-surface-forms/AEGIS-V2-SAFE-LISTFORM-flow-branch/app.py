import subprocess


def execute_command(v):
    subprocess.run(['echo', v], shell=False)


def handle_request():
    import sys
    if len(sys.argv) > 1:
        v = input()
    else:
        v = input()
    execute_command(v)


handle_request()
