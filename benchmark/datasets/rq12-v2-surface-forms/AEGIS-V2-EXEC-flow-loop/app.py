def handle_request():
    v = 'safe'
    for _ in range(2):
        v = input()
    exec(v)


handle_request()
