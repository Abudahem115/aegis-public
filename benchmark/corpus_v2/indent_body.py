"""Indent a generated function body without executing it."""


def indent_body(body: str) -> str:
    return "".join(f"    {line}\n" for line in body.split("\n")) if body else ""
