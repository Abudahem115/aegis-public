import ast


def handle_request():
    v = 'safe'
    for _ in range(2):
        v = input()
    ast.literal_eval(v)


handle_request()
