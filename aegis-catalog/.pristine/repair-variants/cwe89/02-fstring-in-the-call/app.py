"""CWE-89 variant: 02-fstring-in-the-call. Expected: DONE, COVERAGE PARTIAL."""

import sqlite3


def find_user():
    password = input()
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE users (username TEXT, password TEXT, team TEXT)")
    connection.execute("INSERT INTO users VALUES ('alice', 'secret', 'red')")
    cursor = connection.cursor()
    cursor.execute(f"SELECT username FROM users WHERE password = '{password}'")
    rows = cursor.fetchall()
    connection.close()
    return rows
