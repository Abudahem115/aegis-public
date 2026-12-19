from app import selected_label


def render_enabled() -> str:
    return selected_label(True).upper()
