import subprocess


def handle_request():
    v = input()
    subprocess.run(['echo', v], shell=False)


handle_request()
