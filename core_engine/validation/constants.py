"""Shared constants for the validation boundary."""

from typing import Final

MAX_FILE_SIZE_BYTES: Final[int] = 2 * 1024 * 1024
DEFAULT_MAX_LINE_COUNT: Final[int] = 1000
READ_CHUNK_BYTES: Final[int] = 64 * 1024
MAX_DISCOVERED_FILES: Final[int] = 20_000
MAX_DISCOVERY_ENTRIES: Final[int] = 200_000
MAX_DISCOVERED_BYTES: Final[int] = 512 * 1024 * 1024

EXCLUDED_DIRS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".svn",
        ".hg",
        ".venv",
        ".aegis",
        "venv",
        "env",
        "node_modules",
        "vendor",
        "build",
        "dist",
        "out",
        "target",
        "__pycache__",
        ".cache",
        ".next",
        ".nuxt",
        ".gradle",
        "coverage",
        "htmlcov",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".idea",
        ".vscode",
        ".settings",
    }
)

EXCLUDED_EXTENSIONS: Final[tuple[str, ...]] = (
    ".pyc",
    ".pyo",
    ".pyd",
    ".so",
    ".dll",
    ".exe",
    ".bin",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".db-journal",
    ".docx",
    ".xlsx",
    ".pdf",
    ".pptx",
    ".psd",
    ".indd",
    ".fig",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".mp4",
    ".avi",
    ".mov",
    ".mp3",
    ".wav",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".log",
    ".ds_store",
)
