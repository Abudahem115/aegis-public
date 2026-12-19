"""CWE-89 variant: 05-unquoted-value-refused. Expected: STOPS at step 15 (an unquoted value splices SQL syntax, not a value)."""

import sqlite3


def find_user():
    team_id = input()
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE users (username TEXT, password TEXT, team TEXT)")
    connection.execute("INSERT INTO users VALUES ('alice', 'secret', 'red')")
    cursor = connection.cursor()
    cursor.execute(f"SELECT username FROM users WHERE rowid = {team_id}")
    rows = cursor.fetchall()
    connection.close()
    return rows
