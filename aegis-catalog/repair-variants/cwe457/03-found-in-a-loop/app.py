"""CWE-457 variant: 03-found-in-a-loop. Expected: DONE, COVERAGE PARTIAL."""


def find_admin(users, wanted):
    for user in users:
        if user == wanted:
            admin = user
    return admin
