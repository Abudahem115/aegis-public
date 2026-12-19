"""Single bounded-purpose Tree-sitter query for Python imports."""

PYTHON_IMPORT_QUERY = """
[
  (import_statement)
  (import_from_statement)
  (future_import_statement)
] @import.statement
"""
