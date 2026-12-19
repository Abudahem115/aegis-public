import subprocess


def handle_request():
    v = input()
    subprocess.run(v, shell=True)


handle_request()
