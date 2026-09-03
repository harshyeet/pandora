"""String extraction primitives and the shared result type."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

PRINTABLE = rb"[\x20-\x7e\t]"


def _ascii_re(min_len: int) -> re.Pattern[bytes]:
    return re.compile(PRINTABLE + b"{%d,}" % min_len)


def _utf16_re(min_len: int) -> re.Pattern[bytes]:
    return re.compile(b"(?:" + PRINTABLE + b"\x00){%d,}" % min_len)
