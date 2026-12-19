def source():
    yield input()


for code in source():
    eval(code)
