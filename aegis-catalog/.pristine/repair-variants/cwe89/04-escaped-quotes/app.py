"""CWE-89 variant: 04-escaped-quotes. Expected: DONE, COVERAGE PARTIAL."""

import sqlite3


def find_user():
    name = input()
    sql = f'SELECT password FROM users WHERE username = \'{name}\''
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE users (username TEXT, password TEXT, team TEXT)")
    connection.execute("INSERT INTO users VALUES ('alice', 'secret', 'red')")
    cursor = connection.cursor()
    cursor.execute(sql)
    rows = cursor.fetchall()
    connection.close()
    return rows
