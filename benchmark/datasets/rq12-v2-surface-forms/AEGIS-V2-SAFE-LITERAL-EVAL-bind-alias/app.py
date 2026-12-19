import ast as a


def handle_request():
    v = input()
    a.literal_eval(v)


handle_request()
