import subprocess


class Job:
    def __init__(self):
        self.command = input()


job = Job()
subprocess.run(job.command, shell=True)
