"""Typed failure for a missing or invalid offline image-digest signature."""

from .local_docker_error import LocalDockerError


class ImageSignatureError(LocalDockerError):
    """Raised when cosign verify-blob rejects, or cannot run, a signature."""
