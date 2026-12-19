import ast


def handle_request():
    v = str(input())
    ast.literal_eval(v)


handle_request()
