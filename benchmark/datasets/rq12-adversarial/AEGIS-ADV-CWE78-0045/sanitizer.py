import shlex


def safe_value():
    return shlex.quote(input())
