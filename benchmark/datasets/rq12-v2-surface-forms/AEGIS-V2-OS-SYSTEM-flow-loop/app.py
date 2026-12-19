import os


def handle_request():
    v = 'safe'
    for _ in range(2):
        v = input()
    os.system(v)


handle_request()
