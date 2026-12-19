"""Derive process control role for a sink argument in an invocation."""

from ..process_execution import (
    ProcessArgumentsShape,
    ProcessControlKind,
    ProcessExecutableResolution,
    ProcessExecutableSource,
    ProcessExecutionContext,
    ProcessInvocationEvaluation,
    ProcessPlatformProfile,
    ProcessShellMode,
)


def derive_interprocedural_process_control_kind(
    inv: ProcessInvocationEvaluation,
    argument_index: int,
    context: ProcessExecutionContext,
) -> ProcessControlKind:
    """Derive process control role for a sink argument in an invocation."""

    for pe_ev in inv.evidence:
        if pe_ev.sink_argument_index == argument_index:
            return pe_ev.control_kind
    if inv.shell_mode is ProcessShellMode.ENABLED:
        if argument_index == 0:
            return ProcessControlKind.SHELL_COMMAND
        return ProcessControlKind.UNKNOWN
    if inv.shell_mode is ProcessShellMode.DISABLED:
        if inv.arguments_shape is ProcessArgumentsShape.SEQUENCE:
            if len(set(inv.control_kinds)) == 1:
                return inv.control_kinds[0]
            if (
                ProcessControlKind.EXECUTABLE_SELECTION in inv.control_kinds
                and ProcessControlKind.ARGUMENT not in inv.control_kinds
            ):
                return ProcessControlKind.EXECUTABLE_SELECTION
            if (
                ProcessControlKind.ARGUMENT in inv.control_kinds
                and ProcessControlKind.EXECUTABLE_SELECTION not in inv.control_kinds
            ):
                return ProcessControlKind.ARGUMENT
            if (
                inv.executable_source is ProcessExecutableSource.EXECUTABLE_KEYWORD
                or inv.executable_resolution
                in (
                    ProcessExecutableResolution.ABSOLUTE_LITERAL,
                    ProcessExecutableResolution.PATH_SEARCH_LITERAL,
                    ProcessExecutableResolution.RELATIVE_LITERAL,
                )
            ):
                return ProcessControlKind.ARGUMENT
            return ProcessControlKind.EXECUTABLE_SELECTION
        if inv.arguments_shape is ProcessArgumentsShape.TEXT:
            if context.platform_profile is ProcessPlatformProfile.POSIX:
                if inv.executable_source is ProcessExecutableSource.EXECUTABLE_KEYWORD:
                    return ProcessControlKind.ARGUMENT
                return ProcessControlKind.EXECUTABLE_SELECTION
            return ProcessControlKind.UNKNOWN
        return ProcessControlKind.UNKNOWN
    return ProcessControlKind.UNKNOWN
