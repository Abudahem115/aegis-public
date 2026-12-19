from subprocess import check_output


def execute_command(v):
    check_output(v, shell=True)


def handle_request():
    v = input()
    execute_command(v)


handle_request()
