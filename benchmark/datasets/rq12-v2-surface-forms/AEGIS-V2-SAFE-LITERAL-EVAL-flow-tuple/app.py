import ast


def handle_request():
    v, _unused = input(), 'literal'
    ast.literal_eval(v)


handle_request()
