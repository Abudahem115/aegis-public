"""Moved to core_engine; re-exported so existing measurement code keeps one implementation."""

from core_engine.patchers.languages.python.python_assigned_value_span import (
    python_assigned_value_span,
)

__all__ = ["python_assigned_value_span"]
