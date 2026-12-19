import ast


def handle_request():
    v = f'({input()})'
    ast.literal_eval(v)


handle_request()
