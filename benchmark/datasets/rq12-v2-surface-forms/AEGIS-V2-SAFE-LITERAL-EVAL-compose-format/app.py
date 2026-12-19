import ast


def handle_request():
    v = '({})'.format(input())
    ast.literal_eval(v)


handle_request()
