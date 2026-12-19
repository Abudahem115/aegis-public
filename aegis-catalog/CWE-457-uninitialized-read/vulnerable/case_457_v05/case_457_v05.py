'''Author-constructed evaluation case. Not a third-party corpus.'''


def handle(rows):
    if rows:
        header = rows[0]
    body = rows[1:]
    return (header, body)
