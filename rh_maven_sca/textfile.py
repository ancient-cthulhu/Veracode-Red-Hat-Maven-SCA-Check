from __future__ import annotations

import codecs
import json
import math
from pathlib import Path
from typing import Any, Union

MAX_INT_DIGITS = 4300


def decode_text(data: bytes) -> str:
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16")
    return data.decode("utf-8-sig")


def read_text(path: Union[str, Path]) -> str:
    return decode_text(Path(path).read_bytes())


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a valid JSON value")


def _parse_int(text: str) -> int:
    if len(text.lstrip("-")) > MAX_INT_DIGITS:
        raise ValueError(f"JSON integer with {len(text)} digits")
    return int(text)


def _parse_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"JSON number {text[:40]} is out of range")
    return value


JSON_HOOKS: dict[str, Any] = {"parse_constant": _reject_constant, "parse_int": _parse_int, "parse_float": _parse_float}


def loads_json(text: str) -> Any:
    try:
        return json.loads(text, **JSON_HOOKS)
    except RecursionError:
        raise ValueError("JSON is nested too deeply") from None


def read_json(path: Union[str, Path]) -> Any:
    return loads_json(read_text(path))
