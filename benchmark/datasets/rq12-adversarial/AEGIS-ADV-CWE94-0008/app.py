SRC = ""


def capture():
    global SRC
    SRC = input()


capture()
exec(SRC)
