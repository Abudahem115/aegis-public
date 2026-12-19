import ast


def handle_request():
    v = '(' + input() + ')'
    ast.literal_eval(v)


handle_request()
