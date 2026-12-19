import ast


def handle_request():
    v = 'safe'
    try:
        v = input()
    except EOFError:
        v = 'safe'
    ast.literal_eval(v)


handle_request()
