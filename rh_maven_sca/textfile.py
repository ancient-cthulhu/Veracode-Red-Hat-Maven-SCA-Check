from __future__ import annotations

import codecs
from pathlib import Path
from typing import Union


def decode_text(data: bytes) -> str:
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16")
    return data.decode("utf-8-sig")


def read_text(path: Union[str, Path]) -> str:
    return decode_text(Path(path).read_bytes())
