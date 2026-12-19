import subprocess


def build():
    captured = input()

    def execute():
        subprocess.run(captured, shell=True)

    return execute


build()()
