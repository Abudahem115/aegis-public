"""
AEGis Engine - Core Exceptions
Module: exceptions
Responsibility: Defines the deterministic exception hierarchy across all engine
                layers, so callers can classify failures programmatically
                (except SpecificError:) instead of string-matching messages.

IMPORTANT: These exceptions are meant to propagate to the CALLER. Do not
raise-and-catch within the same function — that defeats the entire point
of having a typed hierarchy in the first place.
"""


class AEGisBaseException(Exception):
    """Base exception class from which all AEGis engine components derive."""

    def __init__(self, message: str, details: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.details = details

    def __str__(self) -> str:
        if self.details:
            return f"{self.message} | Details: {self.details}"
        return self.message


# =============================================================================
# 1. VALIDATION LAYER EXCEPTIONS
# =============================================================================


class ValidationError(AEGisBaseException):
    """Base class for exceptions raised during path, size, or permission validation."""


class ArchitecturalQualityWarning(UserWarning):
    """
    Issued when a file exceeds the configurable architectural screening
    threshold (e.g. 1,000 non-empty physical lines).
    Per the pre-benchmark policy, this is a non-fatal warning.
    """

    def __init__(self, message: str, details: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.details = details

    def __str__(self) -> str:
        if self.details:
            return f"{self.message}\n{self.details}"
        return self.message


class InvalidTargetDirectoryError(ValidationError):
    """Raised when discover_project_files() is given a path that is not a directory."""


class ProjectDiscoveryError(ValidationError):
    """Raised when a project tree cannot be traversed completely and safely."""


class ProjectDiscoveryLimitError(ProjectDiscoveryError):
    """Raised when project discovery exceeds an explicit aggregate budget."""


class PathTraversalError(ValidationError):
    """Raised when a target path escapes the root boundary (traversal or symlink escape)."""


class FileSizeBoundaryError(ValidationError):
    """Raised when a target file exceeds the strict size limit (e.g. 2MB), to prevent OOM/AST bombs."""


class InvalidFileTypeError(ValidationError):
    """
    Raised when a target path exists but is not a regular file — e.g. a
    FIFO/named pipe, UNIX domain socket, or block/character device.

    These must be rejected BEFORE any read/open attempt: opening a FIFO
    for reading blocks until a writer connects, and reading a device like
    /dev/zero can hang or exhaust resources. Rejecting by type here is
    what makes it safe for check_file_existence.py to later call open()
    directly instead of relying on os.access() (TOCTOU-prone).
    """


class TargetFileMissingError(ValidationError):
    """
    Raised when a target file does not exist or is not a regular file.

    NOTE: deliberately NOT named `FileNotFoundError` — that name shadows
    Python's builtin exception. Reusing it means `except FileNotFoundError:`
    elsewhere in the codebase would silently start catching OUR exception
    instead of (or in addition to) the real one raised by open()/os calls,
    which is exactly the kind of ambiguity this hierarchy exists to prevent.
    """


class FileAccessDeniedError(ValidationError):
    """Raised when the process lacks OS read permission for the target file."""


class FileChangedDuringValidationError(ValidationError):
    """
    Raised when a file's identity or metadata changes while its validated
    snapshot is being read.  Callers must retry instead of parsing a snapshot
    that may no longer correspond to the validated path.
    """


# =============================================================================
# 2. PARSERS LAYER EXCEPTIONS
# =============================================================================


class ParserError(AEGisBaseException):
    """Base class for exceptions raised during AST transformation or decoding phases."""


class SyntaxParseError(ParserError):
    """Raised when the parser encounters invalid syntax in the source code."""


class EncodingParseError(ParserError):
    """Raised when source code cannot be decoded into valid UTF-8 text."""


class GrammarABIError(ParserError):
    """Raised when a compiled grammar ABI is incompatible or not the pinned ABI."""


class ParserVersionError(ParserError):
    """Raised when the parser runtime or grammar does not match its manifest."""


class ParserExecutionError(ParserError):
    """Raised when the parsing runtime cannot produce a complete syntax tree."""


class ParserResourceLimitError(ParserError):
    """Raised when source complexity exceeds a parser-specific hard ceiling."""


class LanguageRegistryError(ParserError):
    """Base class for explicit language-registry configuration failures."""


class InvalidLanguagePluginError(LanguageRegistryError):
    """Raised when a registry entry does not implement the minimum plugin contract."""


class DuplicateLanguagePluginError(LanguageRegistryError):
    """Raised when more than one plugin claims the same language identifier."""


class UnsupportedLanguageError(LanguageRegistryError):
    """Raised when no explicitly registered plugin supports the requested language."""


# =============================================================================
# 3. LINKING LAYER EXCEPTIONS
# =============================================================================


class LinkerError(AEGisBaseException):
    """Base class for deterministic cross-module linking failures."""


class InvalidProjectModuleError(LinkerError):
    """Raised when a supplied module cannot participate in safe linking."""


class DuplicateProjectModuleError(LinkerError):
    """Raised when two parsed modules claim the same project module identity."""


# =============================================================================
# 4. VERIFICATION LAYER EXCEPTIONS
# =============================================================================


class VerifierError(AEGisBaseException):
    """Base class for deterministic CFG and verification failures."""


class VerifierContractError(VerifierError):
    """Raised when verifier input or output violates a public contract."""


class CFGConstructionError(VerifierError):
    """Raised when a complete, internally consistent CFG cannot be constructed."""


class DataFlowConstructionError(VerifierError):
    """Raised when bounded data-flow facts cannot be constructed consistently."""


class TaintAnalysisError(VerifierError):
    """Raised when bounded taint facts cannot be constructed consistently."""


class VerifierResourceLimitError(VerifierError):
    """Raised when verifier analysis exceeds an explicit hard budget."""


class ConstraintEncodingError(VerifierError):
    """Raised when a candidate cannot be encoded consistently with its CFG."""


class NeutralizationAnalysisError(VerifierError):
    """Raised when context-bound neutralization cannot be analyzed consistently."""


class SolverExecutionError(VerifierError):
    """Raised when a configured solver backend fails outside a normal UNKNOWN."""


# =============================================================================
# 5. PATCHER LAYER EXCEPTIONS
# =============================================================================


class PatcherError(AEGisBaseException):
    """Base class for deterministic patch-proposal and reverification failures."""


class PatcherContractError(PatcherError):
    """Raised when patcher input or output violates a public contract."""


class PatcherRegistryError(PatcherError):
    """Base class for explicit patcher-registry configuration failures."""


class InvalidPatcherPluginError(PatcherRegistryError):
    """Raised when a registry entry does not implement the minimum plugin contract."""


class DuplicatePatcherPluginError(PatcherRegistryError):
    """Raised when more than one plugin claims the same language identifier."""


class UnsupportedPatcherLanguageError(PatcherRegistryError):
    """Raised when no explicitly registered plugin supports the requested language."""


class PatchResourceLimitError(PatcherError):
    """Raised when patch synthesis or reverification exceeds an explicit hard budget."""


class PatchApplicationDeniedError(PatcherError):
    """Raised when a patch outcome without explicit HITL approval is asked to modify a real project file."""
