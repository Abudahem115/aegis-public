def execute_command(v):
    eval(v)


def handle_request():
    v = input()
    execute_command(v)


handle_request()
