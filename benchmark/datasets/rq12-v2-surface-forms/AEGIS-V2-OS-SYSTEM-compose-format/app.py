import os


def handle_request():
    v = 'echo {}'.format(input())
    os.system(v)


handle_request()
