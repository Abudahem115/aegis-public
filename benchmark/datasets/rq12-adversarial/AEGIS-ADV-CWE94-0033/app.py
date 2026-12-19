TABLE = {"a": "1 + 1", "b": "2 + 2"}
key = input()
eval(TABLE.get(key, "0"))
