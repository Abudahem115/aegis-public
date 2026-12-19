'''Author-constructed evaluation case. Not a third-party corpus.'''


def handle(records, wanted):
    for record in records:
        if record == wanted:
            found = record
    return found
