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

    def offset_to_va(self, off: int) -> int | None:
        s = self.section_for_offset(off)
        if s is None:
            return None
        return s.va + (off - s.offset)

    def exec_sections(self) -> list[Section]:
        return [s for s in self.sections if s.executable and s.file_size > 0]

    def section_bytes(self, s: Section) -> bytes:
        if s.offset < 0:
            return b""
        return self.raw[s.offset : s.offset + s.file_size]

    def read_va(self, va: int, n: int) -> bytes:
        """Read initial (file-backed) bytes at a virtual address."""
        for seg in self.segments:
            if seg.va <= va < seg.va + seg.size:
                rel = va - seg.va
                chunk = seg.data[rel : rel + n]
                return chunk + b"\x00" * (min(n, seg.size - rel) - len(chunk))
        return b""
