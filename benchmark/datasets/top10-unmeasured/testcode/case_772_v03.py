'''Author-constructed evaluation case. Not a third-party corpus.'''
import socket
import sqlite3


def handle(path):
    db = sqlite3.connect(path)
    return db.cursor()
