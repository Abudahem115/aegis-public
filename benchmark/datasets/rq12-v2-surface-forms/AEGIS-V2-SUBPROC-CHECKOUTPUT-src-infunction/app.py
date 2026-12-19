import subprocess


def handle_request():
    v = input()
    subprocess.check_output(v, shell=True)


handle_request()
