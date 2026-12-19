"""Render one probe fixture at a chosen call topology."""

from .scope_cases import Topology

# Deliberately unusual names. An earlier probe wrapped bodies in `def run()`,
# which shadowed `from subprocess import run` and made that fixture call
# itself; the engine correctly reported no taint and the probe misread it as
# a false assurance. Names here must not collide with any imported symbol.
ENTRY = "aegis_probe_entry"
SINK_FN = "aegis_probe_sink"
RELAY_FN = "aegis_probe_relay"


def build_fixture(imports: str, sink_expression: str, topology: Topology) -> str:
    """Return fixture source placing the taint flow at the given topology."""

    header = f"{imports}\n\n\n" if imports else ""
    sink_line = f"    {sink_expression}\n"
    if topology is Topology.MODULE_LEVEL:
        return f"{header}v = input()\n{sink_expression}\n"
    if topology is Topology.SAME_FUNCTION:
        return (
            f"{header}def {ENTRY}():\n    v = input()\n{sink_line}\n\n{ENTRY}()\n"
        )
    if topology is Topology.ONE_HOP:
        return (
            f"{header}def {SINK_FN}(v):\n{sink_line}\n\n{SINK_FN}(input())\n"
        )
    return (
        f"{header}def {SINK_FN}(v):\n{sink_line}\n\n"
        f"def {RELAY_FN}(v):\n    {SINK_FN}(v)\n\n\n{RELAY_FN}(input())\n"
    )
