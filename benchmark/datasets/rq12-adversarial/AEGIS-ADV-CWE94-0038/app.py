FLAGS = {"on", "off"}
flag = input()
enabled = flag in FLAGS
eval("1 + 1" if enabled else "0")
