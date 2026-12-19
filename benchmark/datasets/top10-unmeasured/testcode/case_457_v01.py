'''Author-constructed evaluation case. Not a third-party corpus.'''


def handle(flag):
    if flag:
        result = compute(flag)
    return result


def compute(value):
    return value * 2
