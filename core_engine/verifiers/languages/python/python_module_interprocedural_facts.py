"""Copied M13.1 syntax facts for one Python module."""

from dataclasses import dataclass

from .python_call_syntax import PythonCallSyntax
from .python_function_signature import PythonFunctionSignature


@dataclass(frozen=True, slots=True)
class PythonModuleInterproceduralFacts:
    """Own source-normalized facts after the Tree-sitter session ends."""

    module_id: str
    signatures: tuple[PythonFunctionSignature, ...]
    calls: tuple[PythonCallSyntax, ...]
