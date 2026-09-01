"""Binary loading: turn an ELF, PE or raw shellcode file into a uniform memory model.

Everything downstream (static extraction, disassembly, emulation) works on a
``Binary``: a list of sections for labelling, a list of segments describing
what the loader would map, symbols, import slots, and relocation patches.
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass, field

PIE_LOAD_BIAS = 0x400000


class UnsupportedBinary(Exception):
    pass


@dataclass
class Section:
    name: str
    va: int
    size: int
    offset: int  # file offset, -1 if not file backed
    file_size: int
    executable: bool
    writable: bool

    def contains_va(self, va: int) -> bool:
        return self.va <= va < self.va + self.size

    def contains_offset(self, off: int) -> bool:
        return self.offset >= 0 and self.offset <= off < self.offset + self.file_size


@dataclass
class Segment:
    va: int
    size: int
    data: bytes  # may be shorter than size (bss tail)
