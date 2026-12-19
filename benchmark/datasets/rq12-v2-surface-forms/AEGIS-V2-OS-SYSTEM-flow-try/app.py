import os


def handle_request():
    v = 'safe'
    try:
        v = input()
    except EOFError:
        v = 'safe'
    os.system(v)


handle_request()
