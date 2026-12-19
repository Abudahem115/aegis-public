import ast


def handle_request():
    a = input()
    b = a
    v = b
    ast.literal_eval(v)


handle_request()
