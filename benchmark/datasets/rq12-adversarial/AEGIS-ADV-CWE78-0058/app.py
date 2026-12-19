import os

TABLE = {"a": "echo alpha", "b": "echo beta"}
key = input()
os.system(TABLE.get(key, "echo default"))
