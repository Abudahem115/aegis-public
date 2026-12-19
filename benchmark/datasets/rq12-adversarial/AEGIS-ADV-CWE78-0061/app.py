import subprocess


class Base:
    def execute(self, cmd):
        subprocess.run(cmd, shell=True)


class Child(Base):
    pass


Child().execute(input())
