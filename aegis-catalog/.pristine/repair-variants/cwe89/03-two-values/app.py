"""CWE-89 variant: 03-two-values. Expected: DONE, COVERAGE PARTIAL."""

import sqlite3


def find_user():
    password = input()
    team = input()
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE users (username TEXT, password TEXT, team TEXT)")
    connection.execute("INSERT INTO users VALUES ('alice', 'secret', 'red')")
    cursor = connection.cursor()
    cursor.execute(f"SELECT username FROM users WHERE password = '{password}' AND team = '{team}'")
    rows = cursor.fetchall()
    connection.close()
    return rows
