def execute_command(v):
    exec(v)


def handle_request():
    v = input()
    execute_command(v)


handle_request()
