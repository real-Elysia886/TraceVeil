"""Shared validation for the public report extension namespace."""

from __future__ import annotations

import re
from typing import Any

EXTENSION_KEY_RE = re.compile(r"^x_[a-z0-9][a-z0-9_]{0,61}$")
SAFE_VALUE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,79}$")
RAW_PATH_RE = re.compile(
    r"(?:/(?:home|Users|var|etc|tmp|opt|root)/|[A-Za-z]:[/\\]|\\\\[^\\\s]+\\|file://)"
)


class ExtensionValidationError(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def validate_report_extensions(value: Any) -> dict[str, str | int | bool]:
    """Copy an extension mapping once, accepting only safe scalar values."""
    if type(value) is not dict:
        raise ExtensionValidationError("invalid_extensions")

    result: dict[str, str | int | bool] = {}
    for key, item in value.items():
        if type(key) is not str or not EXTENSION_KEY_RE.fullmatch(key):
            raise ExtensionValidationError("invalid_extension_key")
        if type(item) is str:
            if RAW_PATH_RE.search(item):
                raise ExtensionValidationError("raw_path_forbidden")
            if not SAFE_VALUE_RE.fullmatch(item):
                raise ExtensionValidationError("unsafe_extension_value")
        elif type(item) not in (int, bool):
            raise ExtensionValidationError("invalid_extension_value")
        result[key] = item
    return result
