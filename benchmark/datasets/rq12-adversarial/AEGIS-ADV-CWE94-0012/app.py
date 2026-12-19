code = "pass"
try:
    code = input()
except EOFError:
    code = "pass"
exec(code)
