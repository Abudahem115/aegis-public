'''Author-constructed evaluation case. Not a third-party corpus.'''


def handle():
    queue = []
    queue.append('first')
    queue.append('second')
    queue.pop(0)
    return queue[1]
