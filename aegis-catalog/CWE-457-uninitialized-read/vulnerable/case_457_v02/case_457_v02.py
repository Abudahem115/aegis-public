'''Author-constructed evaluation case. Not a third-party corpus.'''


def handle(mode, payload):
    if mode == 'json':
        parsed = payload.decode('utf-8')
    elif mode == 'text':
        parsed = payload.decode('latin-1')
    return parsed
