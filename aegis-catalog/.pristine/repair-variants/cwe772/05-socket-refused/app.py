"""CWE-772 variant: 05-socket-refused. Expected: STOPS at step 15 (a socket is not rewritten into a with block, because the engine cannot yet conclude on one)."""

import socket


def fetch_banner(host):
    connection = socket.socket()
    connection.connect((host, 80))
    return connection.recv(16)
