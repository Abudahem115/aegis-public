import os


def execute_command(v):
    os.system(v)


def handle_request():
    v = input()
    execute_command(v)


handle_request()
