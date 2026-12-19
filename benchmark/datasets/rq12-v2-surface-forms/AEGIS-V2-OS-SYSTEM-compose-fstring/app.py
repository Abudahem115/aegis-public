import os


def handle_request():
    v = f'echo {input()}'
    os.system(v)


handle_request()
