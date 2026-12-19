import ast


def execute_command(v):
    ast.literal_eval(v)


def handle_request():
    v = input()
    execute_command(v)


handle_request()
