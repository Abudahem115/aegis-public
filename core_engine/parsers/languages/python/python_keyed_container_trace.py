"""One dictionary name's mentions, in the order they appear in a single block.

Kept beside `python_keyed_container_values` for the same reason the list model
keeps its own trace class: the ordering rules are the model, and reading them
next to the walk that fills them is how the two stay in step.

The block check is what makes source order equal execution order. Two stores to
one key in different branches are not a history this resolves -- they are two
programs, and the blob model is the right answer for them.
"""

from tree_sitter import Node


class PythonKeyedContainerTrace:
    """Collect one name's stores and reads, and decide if they resolve."""

    def __init__(self) -> None:
        self.block_id: int | None = None
        self.disqualified = False
        # (statement start byte, kind, key, stored value)
        self.events: list[tuple[int, str, str | None, Node | None]] = []

    def record(
        self,
        statement: Node,
        kind: str,
        key: str | None,
        value: Node | None,
    ) -> None:
        """Record one mention, or disqualify the name it belongs to."""

        parent = statement.parent
        if parent is None:
            self.disqualified = True
            return
        if self.block_id is None:
            self.block_id = parent.id
        elif self.block_id != parent.id:
            self.disqualified = True
            return
        self.events.append((statement.start_byte, kind, key, value))

    def values(self) -> dict[str, Node] | None:
        """Return key -> value, or None when the name does not resolve."""

        if self.disqualified:
            return None
        stored: dict[str, Node] = {}
        reads: list[str] = []
        started = False
        for _start, kind, key, value in sorted(self.events, key=lambda item: item[0]):
            if kind == "start":
                if started:
                    return None
                started = True
            elif kind == "store":
                if not started or key is None or value is None or key in stored:
                    return None
                stored[key] = value
            elif kind == "read":
                if key is None:
                    return None
                reads.append(key)
            else:
                return None
        if not started or any(key not in stored for key in reads):
            return None
        return stored
