import ast


def handle_request():
    v = '(%s)' % input()
    ast.literal_eval(v)


handle_request()
