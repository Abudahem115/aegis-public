import subprocess


class Runner:
    def go(self, cmd):
        subprocess.run(cmd, shell=True)


Runner().go(input())
