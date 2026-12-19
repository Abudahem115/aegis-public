"""Single bounded-purpose Tree-sitter query for named Python definitions."""

PYTHON_DEFINITION_QUERY = """
(function_definition
  name: (identifier) @definition.name) @definition.node

(class_definition
  name: (identifier) @definition.name) @definition.node
"""
