'''Author-constructed evaluation case. Not a third-party corpus.'''


def handle():
    parts = []
    parts.append('alpha')
    parts.append('beta')
    parts.append('gamma')
    parts.pop(0)
    return parts[1]
