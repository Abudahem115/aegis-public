'''Author-constructed evaluation case. Not a third-party corpus.'''
import socket
import sqlite3


def handle(path):
    f = open(path)
    g = open(path)
    data = f.read() + g.read()
    f.close()
    g.close()
    return data
