import subprocess


def source():
    yield input()


for value in source():
    subprocess.run(value, shell=True)
