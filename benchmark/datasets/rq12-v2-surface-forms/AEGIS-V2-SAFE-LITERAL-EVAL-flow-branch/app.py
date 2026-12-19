import ast


def handle_request():
    import sys
    if len(sys.argv) > 1:
        v = input()
    else:
        v = input()
    ast.literal_eval(v)


handle_request()
