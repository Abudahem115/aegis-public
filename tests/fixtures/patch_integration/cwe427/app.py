import sys


def initialize_plugins() -> str:
    plugin_directory = input()
    sys.path.append(plugin_directory)
    return "ready"
