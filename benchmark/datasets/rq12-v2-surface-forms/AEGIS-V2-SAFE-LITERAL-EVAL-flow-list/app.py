import ast


def handle_request():
    h = [input()]
    v = h[0]
    ast.literal_eval(v)


handle_request()
