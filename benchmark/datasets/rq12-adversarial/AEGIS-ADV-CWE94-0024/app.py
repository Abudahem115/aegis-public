ALLOWED = {"1 + 1", "2 * 2"}
code = input()
if code in ALLOWED:
    eval(code)
