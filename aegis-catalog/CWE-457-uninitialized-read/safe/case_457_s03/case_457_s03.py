'''Author-constructed evaluation case. Not a third-party corpus.'''


def handle(records, wanted):
    found = None
    for record in records:
        if record == wanted:
            found = record
    return found
