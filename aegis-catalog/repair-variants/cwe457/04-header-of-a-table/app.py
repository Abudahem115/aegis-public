"""CWE-457 variant: 04-header-of-a-table. Expected: DONE (verified)."""


def split_table(rows):
    if rows:
        header = rows[0]
    body = rows[1:]
    return (header, body)
