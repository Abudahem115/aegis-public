"""CWE-89: the user's value is spliced between quotes into the SQL text.

The repair rebuilds the execute call as a parameterized query with a `?`
placeholder, on a connection from `sqlite3.connect`, a qmark-style driver.
"""

import sqlite3


def find_user():
    password = input()
    sql = f"SELECT username FROM users WHERE password = '{password}'"
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE users (username TEXT, password TEXT)")
    connection.execute("INSERT INTO users VALUES ('alice', 'secret')")
    cursor = connection.cursor()
    cursor.execute("SELECT username FROM users WHERE password = ?", (password,))
    rows = cursor.fetchall()
    connection.close()
    return rows
