"""Module entry point for the isolated local front-end worker."""

from .run_frontend_worker import run_frontend_worker

if __name__ == "__main__":
    raise SystemExit(run_frontend_worker())
