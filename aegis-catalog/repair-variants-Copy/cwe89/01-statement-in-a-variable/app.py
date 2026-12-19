"""CWE-89 variant: 01-statement-in-a-variable. Expected: DONE, COVERAGE PARTIAL."""

import sqlite3


def find_user():
    password = input()
    sql = f"SELECT username FROM users WHERE password = '{password}'"
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE users (username TEXT, password TEXT, team TEXT)")
    connection.execute("INSERT INTO users VALUES ('alice', 'secret', 'red')")
    cursor = connection.cursor()
    cursor.execute(sql)
    rows = cursor.fetchall()
    connection.close()
    return rows
