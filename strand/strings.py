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

    def to_dict(self) -> dict:
        d = {
            "value": self.value,
            "kind": self.kind,
            "encoding": self.encoding,
            "score": round(self.score, 2),
            "tags": self.tags,
        }
        for k in ("offset", "va", "function", "callsite", "xor_key"):
            v = getattr(self, k)
            if v is not None:
                d[k] = v
        if self.section:
            d["section"] = self.section
        return d


def extract(data: bytes, min_len: int = 4) -> list[tuple[int, str, str]]:
    """Return (offset, value, encoding) for every ASCII and UTF-16LE run in *data*."""
    out: list[tuple[int, str, str]] = []
    for m in _ascii_re(min_len).finditer(data):
        out.append((m.start(), m.group().decode("ascii"), "ascii"))
    for m in _utf16_re(min_len).finditer(data):
        out.append((m.start(), m.group().decode("utf-16le"), "utf-16le"))
    out.sort(key=lambda t: t[0])
    return out


def static_strings(binary, min_len: int = 4) -> list[StringHit]:
    hits = []
    for off, value, enc in extract(binary.raw, min_len):
        sec = binary.section_for_offset(off)
        hits.append(
            StringHit(
                value=value,
                kind="static",
                encoding=enc,
                offset=off,
                va=binary.offset_to_va(off),
                section=sec.name if sec else None,
            )
        )
    return hits
