"""Reviewed Python 3.12 top-ten AI-code family call-surface catalog."""

from ...parsers.languages.python.python_credential_argument_target import (
    PYTHON_CREDENTIAL_ARGUMENT_TARGET,
)
from ...parsers.languages.python.python_db_cursor_target import (
    PYTHON_DB_CURSOR_EXECUTE_TARGET,
)
from ...parsers.languages.python.python_http_response_return_target import (
    PYTHON_HTTP_RESPONSE_RETURN_TARGET,
)
from ...parsers.languages.python.python_local_read_target import (
    PYTHON_LOCAL_READ_TARGET,
)
from ...parsers.languages.python.python_module_state_store_target import (
    PYTHON_MODULE_STATE_STORE_TARGET,
)
from ...parsers.languages.python.python_pathlib_receiver_calls import (
    PATHLIB_RECEIVER_TARGETS,
)
from ...parsers.languages.python.python_resource_binding_target import (
    PYTHON_RESOURCE_BINDING_TARGET,
    PYTHON_RESOURCE_CONSTRUCTORS,
)
from ...parsers.languages.python.python_sequence_index_targets import (
    PYTHON_INDEXED_READ_TARGET,
)
from .constants import (
    FAMILY_COVERAGE_SCHEMA_VERSION,
    PYTHON_312_FAMILY_COVERAGE_PROFILE_ID,
    PYTHON_312_FAMILY_COVERAGE_PROFILE_VERSION,
)
from .family_coverage_support import FamilyCoverageSupport
from .family_coverage_surface import FamilyCoverageSurface
from .family_coverage_surface_order_key import family_coverage_surface_order_key
from .python_family_coverage_profile import PythonFamilyCoverageProfile
from .validate_python_family_coverage_profile import (
    validate_python_family_coverage_profile,
)


def python_312_family_coverage_profile() -> PythonFamilyCoverageProfile:
    """Return the immutable Python 3.12 standard-library coverage catalog."""

    precise = FamilyCoverageSupport.PRECISE_RULE
    boundary = FamilyCoverageSupport.CONSERVATIVE_BOUNDARY
    surfaces = (
        FamilyCoverageSurface("CWE-78", ("os", "system"), (0,), precise),
        FamilyCoverageSurface("CWE-78", ("subprocess", "run"), (0,), precise),
        FamilyCoverageSurface("CWE-78", ("subprocess", "Popen"), (0,), precise),
        FamilyCoverageSurface("CWE-78", ("subprocess", "call"), (0,), precise),
        FamilyCoverageSurface(
            "CWE-78", ("subprocess", "check_call"), (0,), precise
        ),
        FamilyCoverageSurface(
            "CWE-78", ("subprocess", "check_output"), (0,), precise
        ),
        FamilyCoverageSurface("CWE-78", ("os", "popen"), (0,), boundary),
        FamilyCoverageSurface(
            "CWE-78", ("subprocess", "getoutput"), (0,), boundary
        ),
        FamilyCoverageSurface(
            "CWE-78", ("subprocess", "getstatusoutput"), (0,), boundary
        ),
        FamilyCoverageSurface(
            "CWE-78", ("asyncio", "create_subprocess_shell"), (0,), boundary
        ),
        FamilyCoverageSurface(
            "CWE-78", ("asyncio", "create_subprocess_exec"), (0,), boundary
        ),
        FamilyCoverageSurface("CWE-78", ("pty", "spawn"), (0,), boundary),
        *(
            FamilyCoverageSurface("CWE-78", ("os", name), (0,), boundary)
            for name in (
                "execl",
                "execle",
                "execlp",
                "execlpe",
                "execv",
                "execve",
                "execvp",
                "execvpe",
                "spawnl",
                "spawnle",
                "spawnlp",
                "spawnlpe",
                "spawnv",
                "spawnve",
                "spawnvp",
                "spawnvpe",
                "posix_spawn",
                "posix_spawnp",
                "startfile",
            )
        ),
        # `execute` on a proven cursor. The parser resolves the receiver to
        # `<db-cursor>` before this is compared, the same way it resolves an
        # imported module, so one surface covers every program.
        FamilyCoverageSurface(
            "CWE-89", PYTHON_DB_CURSOR_EXECUTE_TARGET, (0,), precise
        ),
        # CWE-22. The three call surfaces the file-open rule proves, and
        # then the rest of the standard library's path-taking APIs as
        # boundaries: naming a file is not a rare operation, and a catalog
        # that stopped at `open` would report full coverage of a module
        # that reaches the filesystem through `shutil` instead.
        # CWE-22. A `Path` object carries the path in its receiver, so the
        # eight operations below are precise surfaces on argument zero --
        # the receiver the parser resolved, not a written argument.
        *(
            FamilyCoverageSurface("CWE-22", path, (0,), precise)
            for path in PATHLIB_RECEIVER_TARGETS
        ),
        FamilyCoverageSurface("CWE-22", ("codecs", "open"), (0,), precise),
        FamilyCoverageSurface("CWE-22", ("open",), (0,), precise),
        FamilyCoverageSurface(
            "CWE-22", ("os", "path", "exists"), (0,), precise
        ),
        FamilyCoverageSurface("CWE-22", ("io", "open"), (0,), boundary),
        FamilyCoverageSurface("CWE-22", ("pathlib", "Path"), (0,), boundary),
        *(
            FamilyCoverageSurface("CWE-22", ("os", name), (0,), boundary)
            for name in (
                "chmod",
                "chown",
                "link",
                "listdir",
                "makedirs",
                "mkdir",
                "open",
                "readlink",
                "remove",
                "removedirs",
                "rename",
                "renames",
                "replace",
                "rmdir",
                "scandir",
                "stat",
                "symlink",
                "truncate",
                "unlink",
                "walk",
            )
        ),
        *(
            FamilyCoverageSurface(
                "CWE-22", ("os", "path", name), (0,), boundary
            )
            for name in (
                "abspath",
                "getmtime",
                "getsize",
                "isdir",
                "isfile",
                "islink",
                "join",
                "realpath",
            )
        ),
        *(
            FamilyCoverageSurface("CWE-22", ("shutil", name), (0,), boundary)
            for name in (
                "copy",
                "copy2",
                "copyfile",
                "copytree",
                "make_archive",
                "move",
                "rmtree",
                "unpack_archive",
            )
        ),
        *(
            FamilyCoverageSurface("CWE-22", (module, "open"), (0,), boundary)
            for module in ("bz2", "gzip", "lzma", "tarfile")
        ),
        FamilyCoverageSurface(
            "CWE-22", ("zipfile", "ZipFile"), (0,), boundary
        ),
        # CWE-330. The store is the precise surface -- the parser resolves
        # `mysession[cookie] = value` to it before this is compared -- and
        # the generator calls are boundaries: a `random` value that never
        # reaches shared state is not a finding, but a module that draws
        # one is not fully accounted for either.
        FamilyCoverageSurface(
            "CWE-330", PYTHON_MODULE_STATE_STORE_TARGET, (0,), precise
        ),
        *(
            FamilyCoverageSurface("CWE-330", ("random", name), (), boundary)
            for name in (
                "betavariate",
                "choice",
                "choices",
                "expovariate",
                "gammavariate",
                "gauss",
                "getrandbits",
                "lognormvariate",
                "normalvariate",
                "paretovariate",
                "randbytes",
                "randint",
                "random",
                "randrange",
                "sample",
                "seed",
                "setstate",
                "shuffle",
                "triangular",
                "uniform",
                "vonmisesvariate",
                "weibullvariate",
            )
        ),
        # CWE-79. The resolved return is the precise surface. The response
        # helpers beside it are boundaries: a handler that answers through
        # `make_response` or renders a template puts a value in front of a
        # browser without returning it directly, and this engine does not
        # follow it there.
        FamilyCoverageSurface(
            "CWE-79", PYTHON_HTTP_RESPONSE_RETURN_TARGET, (0,), precise
        ),
        *(
            FamilyCoverageSurface("CWE-79", ("flask", name), (0,), boundary)
            for name in (
                "make_response",
                "render_template",
                "render_template_string",
                "jsonify",
                "send_file",
                "send_from_directory",
            )
        ),
        FamilyCoverageSurface("CWE-79", ("markupsafe", "Markup"), (0,), boundary),
        # CWE-427. The three mutations the rule proves, then the loaders
        # that search a path as boundaries: a module resolved by name
        # through one of them is found on whatever `sys.path` holds, and
        # this engine does not follow it there.
        FamilyCoverageSurface(
            "CWE-427", ("sys", "path", "append"), (0,), precise
        ),
        FamilyCoverageSurface(
            "CWE-427", ("sys", "path", "extend"), (0,), precise
        ),
        FamilyCoverageSurface(
            "CWE-427", ("sys", "path", "insert"), (1,), precise
        ),
        *(
            FamilyCoverageSurface("CWE-427", ("os", name), (0,), boundary)
            for name in ("putenv", "unsetenv")
        ),
        *(
            FamilyCoverageSurface("CWE-427", path, (0,), boundary)
            for path in (
                ("ctypes", "CDLL"),
                ("ctypes", "cdll", "LoadLibrary"),
                ("importlib", "reload"),
                ("imp", "load_source"),
                ("pkgutil", "get_loader"),
                ("site", "addsitedir"),
            )
        ),
        # CWE-259. The resolved credential keyword is the precise surface.
        # The authentication calls beside it are boundaries: a credential
        # supplied positionally reaches one of them with nothing in the
        # source saying which parameter it is.
        FamilyCoverageSurface(
            "CWE-259", PYTHON_CREDENTIAL_ARGUMENT_TARGET, (0,), precise
        ),
        *(
            FamilyCoverageSurface("CWE-259", path, (), boundary)
            for path in (
                ("ftplib", "FTP", "login"),
                ("paramiko", "SSHClient", "connect"),
                ("smtplib", "SMTP", "login"),
                ("sqlite3", "connect"),
                ("telnetlib", "Telnet", "login"),
            )
        ),
        # CWE-772. The resolved binding is the precise surface. Every
        # constructor is a boundary as well: a resource acquired without
        # being bound to a name -- returned directly, or passed straight
        # into a call -- is one this analysis cannot follow to a release.
        FamilyCoverageSurface(
            "CWE-772", PYTHON_RESOURCE_BINDING_TARGET, (0,), precise
        ),
        *(
            FamilyCoverageSurface("CWE-772", path, (), boundary)
            for path in PYTHON_RESOURCE_CONSTRUCTORS
        ),
        # CWE-457. The resolved read is the precise surface. The four
        # boundaries below are the calls that can bind a local without
        # any assignment this analysis would see, so a function using
        # one is a function whose bindings it cannot enumerate.
        FamilyCoverageSurface(
            "CWE-457", PYTHON_LOCAL_READ_TARGET, (0,), precise
        ),
        *(
            FamilyCoverageSurface("CWE-457", path, (), boundary)
            for path in (
                ("eval",),
                ("exec",),
                ("globals",),
                ("locals",),
                ("vars",),
            )
        ),
        # CWE-125. The resolved read is the only surface, and there is no
        # boundary list beside it: a container this parser cannot count is
        # not a conservative boundary, it is a question never asked.
        FamilyCoverageSurface(
            "CWE-125", PYTHON_INDEXED_READ_TARGET, (0,), precise
        ),
        FamilyCoverageSurface("CWE-94", ("eval",), (0,), precise),
        FamilyCoverageSurface("CWE-94", ("exec",), (0,), precise),
        FamilyCoverageSurface("CWE-94", ("compile",), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("__import__",), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("breakpoint",), (), boundary),
        FamilyCoverageSurface("CWE-94", ("timeit", "timeit"), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("timeit", "repeat"), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("timeit", "Timer"), (0, 1), boundary),
        FamilyCoverageSurface("CWE-94", ("profile", "run"), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("profile", "runctx"), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("cProfile", "run"), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("cProfile", "runctx"), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("runpy", "run_module"), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("runpy", "run_path"), (0,), boundary),
        FamilyCoverageSurface(
            "CWE-94", ("importlib", "import_module"), (0,), boundary
        ),
        FamilyCoverageSurface(
            "CWE-94", ("code", "InteractiveInterpreter", "runsource"), (1,), boundary
        ),
        FamilyCoverageSurface(
            "CWE-94", ("code", "InteractiveInterpreter", "runcode"), (1,), boundary
        ),
        FamilyCoverageSurface(
            "CWE-94", ("code", "InteractiveConsole", "push"), (1,), boundary
        ),
        FamilyCoverageSurface("CWE-94", ("types", "FunctionType"), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("types", "CodeType"), (), boundary),
        FamilyCoverageSurface(
            "CWE-94", ("codeop", "compile_command"), (0,), boundary
        ),
        FamilyCoverageSurface("CWE-94", ("pdb", "run"), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("pdb", "runeval"), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("trace", "Trace", "run"), (1,), boundary),
        FamilyCoverageSurface(
            "CWE-94", ("trace", "Trace", "runctx"), (1,), boundary
        ),
        FamilyCoverageSurface(
            "CWE-94", ("zipimport", "zipimporter", "load_module"), (1,), boundary
        ),
        FamilyCoverageSurface(
            "CWE-94", ("zipimport", "zipimporter", "get_code"), (1,), boundary
        ),
        FamilyCoverageSurface(
            "CWE-94", ("pkgutil", "resolve_name"), (0,), boundary
        ),
        FamilyCoverageSurface("CWE-94", ("doctest", "testfile"), (0,), boundary),
        FamilyCoverageSurface("CWE-94", ("doctest", "testmod"), (), boundary),
        *(
            FamilyCoverageSurface(
                "CWE-94",
                ("importlib", "machinery", loader, method),
                (1,),
                boundary,
            )
            for loader in ("SourceFileLoader", "SourcelessFileLoader")
            for method in ("exec_module", "load_module", "get_code")
        ),
        *(
            FamilyCoverageSurface("CWE-94", ("ctypes", name), (0,), boundary)
            for name in (
                "CDLL",
                "PyDLL",
                "WinDLL",
                "OleDLL",
            )
        ),
    )
    profile = PythonFamilyCoverageProfile(
        profile_schema_version=FAMILY_COVERAGE_SCHEMA_VERSION,
        profile_id=PYTHON_312_FAMILY_COVERAGE_PROFILE_ID,
        profile_version=PYTHON_312_FAMILY_COVERAGE_PROFILE_VERSION,
        python_version="3.12",
        platform_profiles=("posix", "windows"),
        cwe_ids=(
            "CWE-125",
            "CWE-22",
            "CWE-259",
            "CWE-330",
            "CWE-427",
            "CWE-457",
            "CWE-772",
            "CWE-78",
            "CWE-79",
            "CWE-89",
            "CWE-94",
        ),
        surfaces=tuple(
            sorted(surfaces, key=family_coverage_surface_order_key)
        ),
        limitations=(
            "Only source present inside the scan root is analyzed.",
            "Absent third-party and native implementation bodies remain inconclusive.",
            "Dynamic dispatch, reflection, and runtime namespace mutation remain inconclusive unless an exact rule proves the candidate.",
            "Web framework file-serving helpers are outside this standard-library catalog and are not counted as covered surfaces.",
            "A weak generator reached through a SystemRandom instance records a different call path and is not accounted for by these surfaces.",
            "A response produced by a template or a response helper rather than a returned value is a conservative boundary, not a covered surface.",
            "Rebinding sys.path outright or assigning into one of its indices is an attribute store this catalog does not cover.",
            "A credential supplied positionally is a conservative boundary: nothing in the source says which parameter it is.",
            "A resource released on the happy path and leaked on an exception satisfies the modeled release profile; exception paths are not distinguished.",
            "A `del` statement unbinds a name without a call, so it is not a surface this catalog can list and not a binding this analysis models.",
            "An index read is a covered surface only on a list reconstructed in one block; a container built by a loop or indexed by a name is not counted either way.",
            "A pathlib receiver is resolved only from an import-backed constructor through unconditional local stores and `/` composition; a Path reaching a function as a parameter or an attribute is not resolved.",
        ),
    )
    validate_python_family_coverage_profile(profile)
    return profile
