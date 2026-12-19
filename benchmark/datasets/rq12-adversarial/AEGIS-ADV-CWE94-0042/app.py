def wrap(fn):
    def inner(src):
        return fn(src)
    return inner


@wrap
def run(src):
    exec(src)


run(input())
