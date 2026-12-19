'''Author-constructed evaluation case. Not a third-party corpus.'''
import socket
import sqlite3


def handle(path):
    s = socket.socket()
    try:
        return 1
    finally:
        s.close()
