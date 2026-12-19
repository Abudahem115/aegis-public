import builtins

code = input()
getattr(builtins, "exec")(code)
