import ast


def handle_request():
    v = ''.join(['(', input(), ')'])
    ast.literal_eval(v)


handle_request()
