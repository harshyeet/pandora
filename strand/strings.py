"""String extraction primitives and the shared result type."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

PRINTABLE = rb"[\x20-\x7e\t]"


def _ascii_re(min_len: int) -> re.Pattern[bytes]:
    return re.compile(PRINTABLE + b"{%d,}" % min_len)


def _utf16_re(min_len: int) -> re.Pattern[bytes]:
    return re.compile(b"(?:" + PRINTABLE + b"\x00){%d,}" % min_len)


@dataclass
class StringHit:
    value: str
    kind: str  # static | stack | tight | decoded | xor
    encoding: str  # ascii | utf-16le
    offset: int | None = None  # file offset (static/xor)
    va: int | None = None  # virtual address where the string lives / was built
    section: str | None = None
    function: int | None = None  # function that built it (stack/tight) or decoder
    callsite: int | None = None  # decoder call site
    xor_key: int | None = None
    score: float = 0.0
    tags: list[str] = field(default_factory=list)
