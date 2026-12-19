def walk(code, depth):
    if depth == 0:
        exec(code)
        return
    walk(code, depth - 1)


walk(input(), 3)
