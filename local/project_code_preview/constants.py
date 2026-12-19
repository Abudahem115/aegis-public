"""Versioned opt-in preview boundary; no existing wire version is repurposed."""

PROJECT_CODE_PREVIEW_PROTOCOL = "aegis.frontend-worker/4.0.0"
# The worker report is validated before controller-owned execution provenance is
# attached.  It therefore has its own schema identity instead of pretending to
# be the decorated CLI report emitted to the caller.
PROJECT_CODE_PREVIEW_WORKER_REPORT_SCHEMA = (
    "aegis.frontend-worker.project-code-report/1.0.0"
)
PROJECT_CODE_PREVIEW_CONTROLLER_REPORT_SCHEMA = (
    "aegis.cli.frontend-report.v7-preview-controller"
)
PROJECT_CODE_PREVIEW_REPORT_SCHEMA = "aegis.cli.frontend-report.v7-preview"
PROJECT_CODE_PREVIEW_SCHEMA = "aegis.cli.project-code-preview/0.1.0"
PROJECT_CODE_PREVIEW_LIMITATION = (
    "Experimental project-code analysis covers only its declared conditional "
    "violation profile; no whole-project negative or patch approval is available."
)
