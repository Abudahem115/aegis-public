import os


def handle_request():
    v = ' '.join(['echo', input()])
    os.system(v)


handle_request()
