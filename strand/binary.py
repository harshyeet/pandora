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


@dataclass
class Binary:
    path: str
    fmt: str  # "elf" | "pe" | "raw"
    bits: int  # 32 | 64
    abi: str  # "sysv" | "ms" | "cdecl"
    raw: bytes
    entry: int
    image_base: int
    sections: list[Section] = field(default_factory=list)
    segments: list[Segment] = field(default_factory=list)
    symbols: dict[int, tuple[str, int]] = field(default_factory=dict)  # va -> (name, size)
    imports: dict[int, str] = field(default_factory=dict)  # import slot va -> name
    patches: list[tuple[int, bytes]] = field(default_factory=list)  # relocations to apply

    @property
    def ptr_size(self) -> int:
        return self.bits // 8

    def section_for_va(self, va: int) -> Section | None:
        for s in self.sections:
            if s.contains_va(va):
                return s
        return None

    def section_for_offset(self, off: int) -> Section | None:
        for s in self.sections:
            if s.contains_offset(off):
                return s
        return None
