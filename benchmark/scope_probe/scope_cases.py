"""The probe matrix: sink family, expression shape, and name binding."""

from enum import StrEnum


class Topology(StrEnum):
    """Where the taint source sits relative to the sink."""

    MODULE_LEVEL = "module_level"
    SAME_FUNCTION = "same_function"
    ONE_HOP = "one_hop"
    TWO_HOPS = "two_hops"


# (label, group, imports, sink_expression, truly_vulnerable)
SCOPE_CASES: tuple[tuple[str, str, str, str, bool], ...] = (
    # -- declared sinks, plain variable argument --
    ("subprocess.run", "sink", "import subprocess",
     "subprocess.run(v, shell=True)", True),
    ("subprocess.Popen", "sink", "import subprocess",
     "subprocess.Popen(v, shell=True)", True),
    ("subprocess.call", "sink", "import subprocess",
     "subprocess.call(v, shell=True)", True),
    ("subprocess.check_call", "sink", "import subprocess",
     "subprocess.check_call(v, shell=True)", True),
    ("subprocess.check_output", "sink", "import subprocess",
     "subprocess.check_output(v, shell=True)", True),
    ("os.system", "sink", "import os", "os.system(v)", True),
    ("eval", "sink", "", "eval(v)", True),
    ("exec", "sink", "", "exec(v)", True),

    # -- expression shape, os.system family --
    ("os concat", "shape", "import os", "os.system('echo ' + v)", True),
    ("os f-string", "shape", "import os", "os.system(f'echo {v}')", True),
    ("os percent", "shape", "import os", "os.system('echo %s' % v)", True),
    ("os join", "shape", "import os", "os.system(' '.join(['echo', v]))", True),

    # -- expression shape, subprocess family --
    ("sp concat", "shape", "import subprocess",
     "subprocess.run('echo ' + v, shell=True)", True),
    ("sp f-string", "shape", "import subprocess",
     "subprocess.run(f'echo {v}', shell=True)", True),

    # -- name binding --
    ("alias sp.run", "binding", "import subprocess as sp",
     "sp.run(v, shell=True)", True),
    ("from-import run", "binding", "from subprocess import run as sprun",
     "sprun(v, shell=True)", True),
    ("keyword args=", "binding", "import subprocess",
     "subprocess.Popen(args=v, shell=True)", True),
    ("getattr dispatch", "binding", "import os",
     "getattr(os, 'system')(v)", True),

    # -- safe controls: a detection here would be a false positive --
    ("SAFE shlex.quote", "control", "import shlex\nimport subprocess",
     "subprocess.run('echo ' + shlex.quote(v), shell=True)", False),
    ("SAFE list form", "control", "import subprocess",
     "subprocess.run(['echo', v], shell=False)", False),
    ("SAFE literal only", "control", "import os",
     "os.system('echo literal')", False),
    ("SAFE ast.literal_eval", "control", "import ast",
     "ast.literal_eval(v)", False),
)
