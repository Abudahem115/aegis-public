EXPRESSIONS = ("1 + 1", "3 * 3")
choice = input()
index = 1 if choice == "big" else 0
eval(EXPRESSIONS[index])
