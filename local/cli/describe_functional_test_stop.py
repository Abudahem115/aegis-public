"""Say why the functional-test step stopped, in terms a person can act on."""

from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_status import FunctionalTestStatus

# Docker client wording when the daemon is not running or cannot be reached.
_DAEMON_UNREACHABLE_MARKERS = (
    "failed to connect to the docker api",
    "cannot connect to the docker daemon",
    "is the docker daemon running",
    "error during connect",
    "docker endpoint could not be inspected",
    "dockerdesktoplinuxengine",
)


def describe_functional_test_stop(
    failed_test: FunctionalTestResult,
    baseline_failed: bool,
) -> str:
    """Return the reason the walk stopped at the functional tests.

    A test that never ran is not a test that failed: a stopped Docker daemon
    and a project without tests are named as such rather than reported as
    tests that do not pass.
    """

    detail = failed_test.detail.lower()
    if failed_test.status is FunctionalTestStatus.ERROR and any(
        marker in detail for marker in _DAEMON_UNREACHABLE_MARKERS
    ):
        return (
            "Docker is not running, so the project's tests could not run. Start "
            "Docker Desktop, wait until it reports that the engine is running, "
            "and run the same command again."
        )
    if failed_test.status is FunctionalTestStatus.ERROR:
        return (
            "Docker could not run the project's tests (see the lines above), so "
            "nothing shows that the repair keeps behaviour."
        )
    if failed_test.status is FunctionalTestStatus.NOT_RUN:
        return (
            "The project has no unittest tests, so nothing can show that the "
            "repair keeps behaviour, and an untested repair is never written. "
            "Add tests, or try a project that has them."
        )
    if baseline_failed:
        return (
            "The project's tests do not pass before the repair, so they cannot "
            "show that it keeps behaviour."
        )
    return "The repair removes the finding, but the project's tests do not pass with it."
