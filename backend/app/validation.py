"""Rules for text that people type, shared by the API models and the importers."""
import re

NO_CONTROL = r"^[^\x00-\x1f\x7f]*$"  # As a pydantic pattern. PostgreSQL rejects NUL, and control characters break one-line displays
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def has_control(text: str) -> bool:
    return bool(_CONTROL.search(text))


def strip_control(text: str) -> str:
    return _CONTROL.sub("", text)
