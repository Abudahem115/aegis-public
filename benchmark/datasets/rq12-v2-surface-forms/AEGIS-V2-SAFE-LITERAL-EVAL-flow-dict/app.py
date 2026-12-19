import ast


def handle_request():
    d = {}
    d['k'] = input()
    v = d['k']
    ast.literal_eval(v)


handle_request()
