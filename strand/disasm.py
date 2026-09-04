"""Function discovery, cross references and per-function code features.

The features computed here drive two heuristics:

* stack-string candidates: functions that store many printable immediates into
  their own stack frame;
* decoder candidates: small functions with a loop that transforms bytes
  (xor / rotate / arithmetic on 8-bit values) and writes them back to memory.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

from .binary import Binary

MAX_FUNC_SIZE = 0x8000
HEX_RE = re.compile(r"^0x[0-9a-f]+$")

FRAME_REGS = {"rsp", "rbp", "esp", "ebp"}
XOR_OPS = {"xor", "pxor", "xorps", "xorpd", "vpxor", "vxorps"}
SHIFT_OPS = {"shl", "shr", "sar", "sal", "rol", "ror", "rcl", "rcr"}
ARITH_OPS = {"add", "sub", "not", "neg", "imul", "mul"}
STORE_OPS = {"mov", "movb", "stosb", "stosw", "movdqu", "movdqa", "movups", "movaps", "vmovdqu"}
JUMPS = {
    "jmp", "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle",
    "js", "jns", "jo", "jno", "jp", "jnp", "jc", "jnc", "loop", "loope", "loopne",
    "jrcxz", "jecxz",
}


PTR_SIZES = {"byte": 1, "word": 2, "dword": 4, "qword": 8}
FRAME_STORE_RE = re.compile(r"^(byte|word|dword|qword) ptr \[(?:rbp|rsp|ebp|esp)\b")
REGS8 = {"al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl"} | {
    f"r{i}b" for i in range(8, 16)
}


def reg_width(name: str) -> int:
    if name in REGS8:
        return 1
    if re.fullmatch(r"r(?:[abcd]x|[sd]i|[sb]p|\d+)", name):
        return 8
    if re.fullmatch(r"e(?:[abcd]x|[sd]i|[sb]p)|r\d+d", name):
        return 4
    if re.fullmatch(r"[abcd]x|[sd]i|[sb]p|r\d+w", name):
        return 2
    return 0


def _parse_imm(s: str) -> int | None:
    try:
        return int(s, 0)
    except ValueError:
        return None


def is_printable(b: int) -> bool:
    return 0x20 <= b <= 0x7E
