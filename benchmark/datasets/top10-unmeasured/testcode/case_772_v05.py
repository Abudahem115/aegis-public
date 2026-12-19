'''Author-constructed evaluation case. Not a third-party corpus.'''
import socket
import sqlite3


def handle(path):
    f = open(path)
    if path:
        return f.read()
    return ''
