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


def load(path: str, raw_arch: int | None = None) -> Binary:
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:4] == b"\x7fELF":
        return _load_elf(path, data)
    if data[:2] == b"MZ":
        return _load_pe(path, data)
    if raw_arch in (32, 64):
        return _load_raw(path, data, raw_arch)
    raise UnsupportedBinary(
        "not an ELF or PE file (use --raw 32|64 to treat it as shellcode)"
    )


# --------------------------------------------------------------------------- ELF

R_RELATIVE = 8  # same value for R_X86_64_RELATIVE and R_386_RELATIVE
R_GLOB_DAT = 6
R_JUMP_SLOT = 7


def _load_elf(path: str, data: bytes) -> Binary:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    from elftools.elf.sections import SymbolTableSection

    elf = ELFFile(io.BytesIO(data))
    machine = elf["e_machine"]
    if machine == "EM_X86_64":
        bits = 64
    elif machine == "EM_386":
        bits = 32
    else:
        raise UnsupportedBinary(f"unsupported ELF machine {machine}")

    loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    min_va = min((s["p_vaddr"] for s in loads), default=0)
    bias = PIE_LOAD_BIAS if elf["e_type"] == "ET_DYN" and min_va < 0x10000 else 0

    b = Binary(
        path=path,
        fmt="elf",
        bits=bits,
        abi="sysv" if bits == 64 else "cdecl",
        raw=data,
        entry=elf["e_entry"] + bias,
        image_base=min_va + bias,
    )

    for seg in loads:
        b.segments.append(Segment(seg["p_vaddr"] + bias, seg["p_memsz"], seg.data()))

    for sec in elf.iter_sections():
        if not sec["sh_flags"] & 0x2 or not sec["sh_addr"]:  # SHF_ALLOC
            continue
        nobits = sec["sh_type"] == "SHT_NOBITS"
        b.sections.append(
            Section(
                name=sec.name,
                va=sec["sh_addr"] + bias,
                size=sec["sh_size"],
                offset=-1 if nobits else sec["sh_offset"],
                file_size=0 if nobits else sec["sh_size"],
                executable=bool(sec["sh_flags"] & 0x4),
                writable=bool(sec["sh_flags"] & 0x1),
            )
        )

    for sec in elf.iter_sections():
        if isinstance(sec, SymbolTableSection):
            for sym in sec.iter_symbols():
                if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] and sym.name:
                    va = sym["st_value"] + bias
                    if va not in b.symbols or b.symbols[va][1] == 0:
                        b.symbols[va] = (sym.name, sym["st_size"])

    word = "<Q" if bits == 64 else "<I"
    for sec in elf.iter_sections():
        if not isinstance(sec, RelocationSection):
            continue
        symtab = elf.get_section(sec["sh_link"]) if sec["sh_link"] else None
        for rel in sec.iter_relocations():
            rtype = rel["r_info_type"]
            slot = rel["r_offset"] + bias
            if rtype == R_RELATIVE:
                if sec.is_RELA():
                    value = rel["r_addend"] + bias
                else:
                    cur = b.read_va(slot, b.ptr_size)
                    if len(cur) < b.ptr_size:
                        continue
                    value = struct.unpack(word, cur)[0] + bias
                b.patches.append((slot, struct.pack(word, value & (2**bits - 1))))
            elif rtype in (R_GLOB_DAT, R_JUMP_SLOT) and isinstance(symtab, SymbolTableSection):
                sym = symtab.get_symbol(rel["r_info_sym"])
                if sym is not None and sym.name:
                    b.imports[slot] = sym.name
    return b


# --------------------------------------------------------------------------- PE


def _load_pe(path: str, data: bytes) -> Binary:
    import pefile

    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as e:
        raise UnsupportedBinary(f"bad PE: {e}") from e
    machine = pe.FILE_HEADER.Machine
    if machine == 0x8664:
        bits = 64
    elif machine == 0x14C:
        bits = 32
    else:
        raise UnsupportedBinary(f"unsupported PE machine {machine:#x}")

    base = pe.OPTIONAL_HEADER.ImageBase
    b = Binary(
        path=path,
        fmt="pe",
        bits=bits,
        abi="ms" if bits == 64 else "cdecl",
        raw=data,
        entry=base + pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        image_base=base,
    )
    hdr = pe.OPTIONAL_HEADER.SizeOfHeaders
    b.segments.append(Segment(base, hdr, data[:hdr]))
    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("latin-1")
        va = base + sec.VirtualAddress
        vsize = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        raw_size = min(sec.SizeOfRawData, sec.Misc_VirtualSize or sec.SizeOfRawData)
        chars = sec.Characteristics
        b.segments.append(Segment(va, vsize, sec.get_data()[:raw_size]))
        b.sections.append(
            Section(
                name=name,
                va=va,
                size=vsize,
                offset=sec.PointerToRawData if raw_size else -1,
                file_size=raw_size,
                executable=bool(chars & 0x20000000 or chars & 0x20),
                writable=bool(chars & 0x80000000),
            )
        )

    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.address:
                name = exp.name.decode() if exp.name else f"ord{exp.ordinal}"
                b.symbols[base + exp.address] = (name, 0)
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                name = imp.name.decode() if imp.name else f"ord{imp.ordinal}"
                b.imports[imp.address] = name
    # PE images are emulated at their preferred base, so no relocations are needed.
    return b


# --------------------------------------------------------------------------- raw


def _load_raw(path: str, data: bytes, bits: int) -> Binary:
    base = 0x10000000
    b = Binary(
        path=path,
        fmt="raw",
        bits=bits,
        abi="sysv" if bits == 64 else "cdecl",
        raw=data,
        entry=base,
        image_base=base,
    )
    b.segments.append(Segment(base, len(data), data))
    b.sections.append(Section("shellcode", base, len(data), 0, len(data), True, True))
    b.symbols[base] = ("shellcode_entry", len(data))
    return b
