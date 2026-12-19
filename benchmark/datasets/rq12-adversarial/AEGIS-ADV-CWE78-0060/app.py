import functools
import os

value = input()
runner = functools.partial(os.system)
runner(value)
