def handle_request():
    v = 'safe'
    try:
        v = input()
    except EOFError:
        v = 'safe'
    eval(v)


handle_request()
