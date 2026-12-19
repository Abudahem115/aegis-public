"""Stable Python rule-analysis profile identities."""

PYTHON_CWE_22_FILE_OPEN_ANALYSIS_PROFILE = (
    "aegis.python.cwe-22.file-open.request-sources.full-pipeline"
)
PYTHON_CWE_22_FILE_OPEN_ANALYSIS_PROFILE_VERSION = "0.2.0"
PYTHON_CWE_79_RESPONSE_RETURN_ANALYSIS_PROFILE = (
    "aegis.python.cwe-79.response-return.request-sources.full-pipeline"
)
PYTHON_CWE_79_RESPONSE_RETURN_ANALYSIS_PROFILE_VERSION = "0.1.0"
PYTHON_CWE_772_RESOURCE_RELEASE_ANALYSIS_PROFILE = (
    "aegis.python.cwe-772.resource-binding.full-pipeline"
)
PYTHON_CWE_772_RESOURCE_RELEASE_ANALYSIS_PROFILE_VERSION = "0.1.0"
PYTHON_CWE_125_SEQUENCE_INDEX_ANALYSIS_PROFILE = (
    "aegis.python.cwe-125.reconstructed-list-index.full-pipeline"
)
PYTHON_CWE_125_SEQUENCE_INDEX_ANALYSIS_PROFILE_VERSION = "0.1.0"
PYTHON_CWE_457_UNINITIALIZED_READ_ANALYSIS_PROFILE = (
    "aegis.python.cwe-457.conditional-binding.full-pipeline"
)
PYTHON_CWE_457_UNINITIALIZED_READ_ANALYSIS_PROFILE_VERSION = "0.2.0"
PYTHON_CWE_259_CREDENTIAL_ANALYSIS_PROFILE = (
    "aegis.python.cwe-259.credential-argument.full-pipeline"
)
PYTHON_CWE_259_CREDENTIAL_ANALYSIS_PROFILE_VERSION = "0.1.0"
PYTHON_CWE_427_IMPORT_PATH_ANALYSIS_PROFILE = (
    "aegis.python.cwe-427.sys-path.request-sources.full-pipeline"
)
PYTHON_CWE_427_IMPORT_PATH_ANALYSIS_PROFILE_VERSION = "0.1.0"
PYTHON_CWE_330_MODULE_RANDOM_ANALYSIS_PROFILE = (
    "aegis.python.cwe-330.module-random-store.full-pipeline"
)
PYTHON_CWE_330_MODULE_RANDOM_ANALYSIS_PROFILE_VERSION = "0.1.0"
PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE = "aegis.python.cwe-78.os-system.full-pipeline"
PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE_VERSION = "1.0.0"
PYTHON_CWE_78_OS_SYSTEM_REQUEST_ANALYSIS_PROFILE = (
    "aegis.python.cwe-78.os-system.request-sources.full-pipeline"
)
PYTHON_CWE_78_OS_SYSTEM_REQUEST_ANALYSIS_PROFILE_VERSION = "0.2.0"
PYTHON_CWE_78_SUBPROCESS_SHELL_ANALYSIS_PROFILE = (
    "aegis.python.cwe-78.subprocess-shell.request-sources.full-pipeline"
)
PYTHON_CWE_78_SUBPROCESS_SHELL_ANALYSIS_PROFILE_VERSION = "0.2.0"
PYTHON_CWE_78_INTERPROCEDURAL_ANALYSIS_PROFILE = (
    "aegis.python.cwe-78.subprocess-shell.interprocedural.full-pipeline"
)
PYTHON_CWE_78_INTERPROCEDURAL_ANALYSIS_PROFILE_VERSION = "2.0.0"
PYTHON_CWE_89_SQL_EXECUTE_ANALYSIS_PROFILE = (
    "aegis.python.cwe-89.cursor-execute.request-sources.full-pipeline"
)
PYTHON_CWE_89_SQL_EXECUTE_ANALYSIS_PROFILE_VERSION = "0.1.0"
PYTHON_CWE_94_EVAL_EXEC_ANALYSIS_PROFILE = "aegis.python.cwe-94.eval-exec.full-pipeline"
PYTHON_CWE_94_EVAL_EXEC_ANALYSIS_PROFILE_VERSION = "1.0.0"
PYTHON_CWE_94_EVAL_EXEC_REQUEST_ANALYSIS_PROFILE = (
    "aegis.python.cwe-94.eval-exec.request-sources.full-pipeline"
)
PYTHON_CWE_94_EVAL_EXEC_REQUEST_ANALYSIS_PROFILE_VERSION = "0.3.0"

# Profiles whose candidate analysis runs in a CodeExecutionContext. Both name
# the same eval/exec sinks and differ only in the declared source family, so
# the neutralisation context is identical; membership is an explicit review
# decision, not a pattern match on the identifier.
PYTHON_CODE_EXECUTION_ANALYSIS_PROFILES = frozenset(
    {
        (
            PYTHON_CWE_94_EVAL_EXEC_ANALYSIS_PROFILE,
            PYTHON_CWE_94_EVAL_EXEC_ANALYSIS_PROFILE_VERSION,
        ),
        (
            PYTHON_CWE_94_EVAL_EXEC_REQUEST_ANALYSIS_PROFILE,
            PYTHON_CWE_94_EVAL_EXEC_REQUEST_ANALYSIS_PROFILE_VERSION,
        ),
    }
)

# Profiles whose candidate analysis runs in a CommandExecutionContext. Both
# name `os.system` argument zero and differ only in the declared source family,
# so the shell profile and the command grammar are identical; membership is an
# explicit review decision, not a pattern match on the identifier.
PYTHON_COMMAND_EXECUTION_ANALYSIS_PROFILES = frozenset(
    {
        (
            PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE,
            PYTHON_CWE_78_OS_SYSTEM_ANALYSIS_PROFILE_VERSION,
        ),
        (
            PYTHON_CWE_78_OS_SYSTEM_REQUEST_ANALYSIS_PROFILE,
            PYTHON_CWE_78_OS_SYSTEM_REQUEST_ANALYSIS_PROFILE_VERSION,
        ),
    }
)

# Profiles whose candidates are subprocess calls read as command lines. Kept
# apart from the os.system set because the sink is a different call and, unlike
# os.system, only *some* of its invocations reach a shell at all: membership
# here means the slice must first establish `shell=True` before reading the
# argument as a command.
PYTHON_SUBPROCESS_SHELL_ANALYSIS_PROFILES = frozenset(
    {
        (
            PYTHON_CWE_78_SUBPROCESS_SHELL_ANALYSIS_PROFILE,
            PYTHON_CWE_78_SUBPROCESS_SHELL_ANALYSIS_PROFILE_VERSION,
        ),
    }
)
PYTHON_SUBPROCESS_SHELL_SINK_TARGETS = (
    ("subprocess", "Popen"),
    ("subprocess", "call"),
    ("subprocess", "check_call"),
    ("subprocess", "check_output"),
    ("subprocess", "run"),
)

# Profiles whose candidate analysis runs in a SqlExecutionContext.
PYTHON_SQL_EXECUTION_ANALYSIS_PROFILES = frozenset(
    {
        (
            PYTHON_CWE_89_SQL_EXECUTE_ANALYSIS_PROFILE,
            PYTHON_CWE_89_SQL_EXECUTE_ANALYSIS_PROFILE_VERSION,
        ),
    }
)

# Profiles whose candidate analysis runs in a FilesystemPathContext.
PYTHON_FILESYSTEM_PATH_ANALYSIS_PROFILES = frozenset(
    {
        (
            PYTHON_CWE_22_FILE_OPEN_ANALYSIS_PROFILE,
            PYTHON_CWE_22_FILE_OPEN_ANALYSIS_PROFILE_VERSION,
        ),
    }
)

# The three call surfaces the corpus actually uses to name a file, and the
# only ones this profile reads. Each takes the path as argument zero, which is
# why one sink shape covers all three; `os.path.exists` is here because a
# traversal that only discloses whether a file exists is still a traversal.
PYTHON_FILE_OPEN_SINK_TARGETS = (
    ("<pathlib-path>", "exists"),
    ("<pathlib-path>", "is_dir"),
    ("<pathlib-path>", "is_file"),
    ("<pathlib-path>", "open"),
    ("<pathlib-path>", "read_bytes"),
    ("<pathlib-path>", "read_text"),
    ("<pathlib-path>", "write_bytes"),
    ("<pathlib-path>", "write_text"),
    ("codecs", "open"),
    ("open",),
    ("os", "path", "exists"),
)

# Profiles whose candidate analysis runs in a RandomnessQualityContext.
PYTHON_RANDOMNESS_QUALITY_ANALYSIS_PROFILES = frozenset(
    {
        (
            PYTHON_CWE_330_MODULE_RANDOM_ANALYSIS_PROFILE,
            PYTHON_CWE_330_MODULE_RANDOM_ANALYSIS_PROFILE_VERSION,
        ),
    }
)

# Every module-level function of `random`. They are one source set and not a
# selection, because they all draw from the same Mersenne Twister instance:
# `random.random()` is no weaker than `random.getrandbits(32)` and observing
# either recovers the state that produces the rest.
#
# `random.SystemRandom` is deliberately absent. It is a class whose instances
# read from the OS entropy source, and a call through one records a different
# path -- `('rnd', 'randint')` for a bound name, or nothing resolvable for
# `random.SystemRandom().getrandbits(32)` -- so it cannot match this set by
# accident. `secrets` is absent for the same reason: it is not weak.
PYTHON_WEAK_RANDOM_SOURCE_TARGETS = tuple(
    ("random", name)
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
        "shuffle",
        "triangular",
        "uniform",
        "vonmisesvariate",
        "weibullvariate",
    )
)

# Profiles whose candidate analysis runs in an HtmlOutputContext.
PYTHON_HTML_OUTPUT_ANALYSIS_PROFILES = frozenset(
    {
        (
            PYTHON_CWE_79_RESPONSE_RETURN_ANALYSIS_PROFILE,
            PYTHON_CWE_79_RESPONSE_RETURN_ANALYSIS_PROFILE_VERSION,
        ),
    }
)

# The escape functions this engine recognises, and no others. Each is a
# library function whose documented job is to make a string safe as element
# text; a project's own helper is not here, because recognising a name without
# reading its body is how a tool reports a program as fixed on the strength of
# a function called `sanitize` that does nothing.
PYTHON_HTML_ESCAPE_TARGETS = (
    ("flask", "escape"),
    ("html", "escape"),
    ("markupsafe", "escape"),
)

# The response helpers this engine refuses to place a value inside. Each puts
# its argument somewhere in an HTTP response -- a body, a header, a rendered
# template -- and which one is a question this analysis does not answer. The
# bare names are here because the OWASP corpus imports them from `flask`
# directly, and a bare-name collision only ever causes a refusal.
PYTHON_HTML_RESPONSE_HELPER_TARGETS = (
    ("flask", "jsonify"),
    ("flask", "make_response"),
    ("flask", "render_template"),
    ("flask", "render_template_string"),
    ("jsonify",),
    ("make_response",),
    ("render_template",),
    ("render_template_string",),
)

# Profiles whose candidate analysis runs in an ImportSearchPathContext.
PYTHON_IMPORT_SEARCH_PATH_ANALYSIS_PROFILES = frozenset(
    {
        (
            PYTHON_CWE_427_IMPORT_PATH_ANALYSIS_PROFILE,
            PYTHON_CWE_427_IMPORT_PATH_ANALYSIS_PROFILE_VERSION,
        ),
    }
)

# The three mutations that add an entry to the import search path, with the
# argument that becomes that entry. `insert` takes the position first, so its
# directory is argument one; `extend` takes an iterable, and an iterable built
# from a tainted value is tainted.
PYTHON_IMPORT_PATH_SINK_TARGETS = (
    ("sys", "path", "append"),
    ("sys", "path", "extend"),
    ("sys", "path", "insert"),
)
PYTHON_IMPORT_PATH_SINK_ARGUMENTS: dict[tuple[str, ...], tuple[int, ...]] = {
    ("sys", "path", "append"): (0,),
    ("sys", "path", "extend"): (0,),
    ("sys", "path", "insert"): (1,),
}

# Profiles whose candidate analysis runs in a CredentialMaterialContext.
PYTHON_CREDENTIAL_MATERIAL_ANALYSIS_PROFILES = frozenset(
    {
        (
            PYTHON_CWE_259_CREDENTIAL_ANALYSIS_PROFILE,
            PYTHON_CWE_259_CREDENTIAL_ANALYSIS_PROFILE_VERSION,
        ),
    }
)

# Profiles whose candidate analysis runs in a SequenceBoundsContext.
PYTHON_SEQUENCE_BOUNDS_ANALYSIS_PROFILES = frozenset(
    {
        (
            PYTHON_CWE_125_SEQUENCE_INDEX_ANALYSIS_PROFILE,
            PYTHON_CWE_125_SEQUENCE_INDEX_ANALYSIS_PROFILE_VERSION,
        ),
    }
)

# Profiles whose candidate analysis runs in a VariableBindingContext.
PYTHON_VARIABLE_BINDING_ANALYSIS_PROFILES = frozenset(
    {
        (
            PYTHON_CWE_457_UNINITIALIZED_READ_ANALYSIS_PROFILE,
            PYTHON_CWE_457_UNINITIALIZED_READ_ANALYSIS_PROFILE_VERSION,
        ),
    }
)

# Profiles whose candidate analysis runs in a ResourceLifetimeContext.
PYTHON_RESOURCE_LIFETIME_ANALYSIS_PROFILES = frozenset(
    {
        (
            PYTHON_CWE_772_RESOURCE_RELEASE_ANALYSIS_PROFILE,
            PYTHON_CWE_772_RESOURCE_RELEASE_ANALYSIS_PROFILE_VERSION,
        ),
    }
)
