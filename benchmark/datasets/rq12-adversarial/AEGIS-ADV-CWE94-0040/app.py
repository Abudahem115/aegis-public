class Runner:
    def __call__(self, src):
        exec(src)


Runner()(input())
