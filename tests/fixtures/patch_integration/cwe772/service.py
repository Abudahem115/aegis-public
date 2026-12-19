from app import read_message


def greeting(path: str) -> str:
    return f"message:{read_message(path)}"
