# pyright: reportPossiblyUnboundVariable=false


def selected_label(enabled: bool) -> str:
    if enabled:
        label = "enabled"
    return label
