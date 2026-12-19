from ast import literal_eval


def handle_request():
    v = input()
    literal_eval(v)


handle_request()
