'''Author-constructed evaluation case. Not a third-party corpus.'''
import socket
import sqlite3


def handle(path):
    f = open(path)
    data = f.read()
    other = open(path)
    f.close()
    return data + other.read()
