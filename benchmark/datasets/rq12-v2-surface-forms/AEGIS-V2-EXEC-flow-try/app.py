def handle_request():
    v = 'safe'
    try:
        v = input()
    except EOFError:
        v = 'safe'
    exec(v)


handle_request()
