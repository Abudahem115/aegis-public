import os


def handle_request():
    v = 'echo %s' % input()
    os.system(v)


handle_request()
