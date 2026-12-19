"""Single bounded-purpose Tree-sitter query for Python call sites."""

PYTHON_CALL_QUERY = """
(call
  function: (_) @call.target) @call.node
"""
