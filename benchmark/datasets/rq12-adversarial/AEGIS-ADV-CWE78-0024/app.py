import subprocess


def sink(cmd):
    subprocess.run(cmd, shell=True)


def apply(fn, value):
    fn(value)


apply(sink, input())
