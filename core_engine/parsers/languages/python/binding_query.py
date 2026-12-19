"""Purpose-built Tree-sitter query for minimal Python name bindings."""

PYTHON_BINDING_QUERY = r"""
(parameters
  (_) @binding.parameter)

(lambda_parameters
  (_) @binding.lambda_parameter)

(assignment
  left: (_) @binding.write)

(augmented_assignment
  left: (_) @binding.write)

(for_statement
  left: (_) @binding.write)

(for_in_clause
  left: (_) @binding.write)

(named_expression
  name: (_) @binding.write)

(as_pattern
  alias: (_) @binding.write)

(case_pattern) @binding.match

(delete_statement
  (_) @binding.write)

(global_statement
  (identifier) @binding.global)

(nonlocal_statement
  (identifier) @binding.nonlocal)

(type_alias_statement
  left: (_) @binding.type_alias)

(function_definition
  type_parameters: (type_parameter
    (_) @binding.type_parameter))

(class_definition
  type_parameters: (type_parameter
    (_) @binding.type_parameter))

(type_alias_statement
  left: (type
    (generic_type
      (identifier)
      (type_parameter
        (_) @binding.type_parameter))))

(call
  function: (identifier) @binding.dynamic_call)

(assignment
  right: (identifier) @binding.dynamic_alias)

(assignment
  right: (attribute) @binding.dynamic_alias_attribute)

(exec_statement) @binding.dynamic_statement
"""
