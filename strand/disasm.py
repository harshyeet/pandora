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


@dataclass
class Function:
    va: int
    end: int
    name: str | None = None
    # code features
    n_insns: int = 0
    calls: int = 0
    back_edges: list[tuple[int, int]] = field(default_factory=list)
    stack_imm_stores: int = 0
    stack_imm_printable: int = 0
    imm_blob: bytes = b""  # printable immediates in program order
    loop_xor: int = 0
    loop_shift: int = 0
    loop_arith8: int = 0
    loop_writes: int = 0
    xrefs: list[tuple[int, int]] = field(default_factory=list)  # (callsite, insn size)

    @property
    def label(self) -> str:
        return self.name or f"sub_{self.va:x}"

    @property
    def has_loop(self) -> bool:
        return bool(self.back_edges)

    @property
    def stack_string_score(self) -> int:
        return self.stack_imm_printable

    @property
    def decoder_score(self) -> float:
        if not self.has_loop or self.loop_writes == 0:
            return 0.0
        transform = 2.0 * self.loop_xor + 1.0 * self.loop_shift + 1.0 * self.loop_arith8
        if transform == 0:
            return 0.0
        score = transform + 1.5 * min(self.loop_writes, 4)
        score += 0.75 * min(len(self.xrefs), 6)
        score -= 1.0 * self.calls
        if self.n_insns > 400:
            score -= 3
        return max(score, 0.0)


class Analysis:
    def __init__(self, binary: Binary):
        self.binary = binary
        mode = CS_MODE_64 if binary.bits == 64 else CS_MODE_32
        self.md = Cs(CS_ARCH_X86, mode)
        self.md_detail = Cs(CS_ARCH_X86, mode)
        self.md_detail.detail = True
        self.functions: dict[int, Function] = {}
        self._starts: list[int] | None = None
        self._discover()

    # ------------------------------------------------------------------ discovery

    def _code_sections(self):
        return [s for s in self.binary.exec_sections() if not s.name.startswith(".plt")]

    def _sweep(self, code: bytes, va: int):
        """Linear sweep that resynchronises after undecodable bytes."""
        pos = 0
        while pos < len(code):
            last = None
            for insn in self.md.disasm_lite(code[pos:], va + pos):
                last = insn
                yield insn
            if last is None:
                pos += 1
            else:
                pos = last[0] + last[1] - va
                if pos < len(code):
                    pos += 1  # skip the byte capstone refused

    def _discover(self) -> None:
        b = self.binary
        code_secs = self._code_sections()

        def in_code(va: int):
            return next((s for s in code_secs if s.contains_va(va)), None)

        starts: dict[int, tuple[str | None, int]] = {}
        for va, (name, size) in b.symbols.items():
            if in_code(va):
                starts[va] = (name, size)
        if in_code(b.entry) and b.entry not in starts:
            starts[b.entry] = (None, 0)

        xrefs: dict[int, list[tuple[int, int]]] = {}
        for sec in code_secs:
            for addr, size, mnem, op in self._sweep(b.section_bytes(sec), sec.va):
                if mnem == "call" and HEX_RE.match(op):
                    tgt = int(op, 16)
                    xrefs.setdefault(tgt, []).append((addr, size))
                    if in_code(tgt) and tgt not in starts:
                        starts[tgt] = (None, 0)

        ordered = sorted(starts)
        for i, va in enumerate(ordered):
            name, size = starts[va]
            sec = in_code(va)
            limit = sec.va + sec.file_size
            if size:
                end = va + size
            else:
                nxt = ordered[i + 1] if i + 1 < len(ordered) else limit
                end = min(nxt, limit, va + MAX_FUNC_SIZE)
            fn = Function(va=va, end=min(end, limit), name=name)
            fn.xrefs = xrefs.get(va, [])
            self.functions[va] = fn
        for fn in self.functions.values():
            self._features(fn)

    # ------------------------------------------------------------------ features

    def disasm(self, fn: Function):
        code = self.binary.read_va(fn.va, fn.end - fn.va)
        return list(self.md_detail.disasm(code, fn.va))

    def _features(self, fn: Function) -> None:
        # disasm_lite + operand-string parsing is several times faster than
        # capstone's detail mode, which matters on multi-megabyte binaries.
        code = self.binary.read_va(fn.va, fn.end - fn.va)
        insns = list(self.md.disasm_lite(code, fn.va))
        fn.n_insns = len(insns)
        blob = bytearray()
        for addr, _size, m, op in insns:
            if m == "call":
                fn.calls += 1
            elif m in JUMPS and HEX_RE.match(op):
                tgt = int(op, 16)
                if fn.va <= tgt <= addr:
                    fn.back_edges.append((addr, tgt))
            elif m in ("mov", "movabs"):
                # immediates written to the frame (stack strings), or loaded into a
                # register first with movabs/mov reg, imm (common at -O2)
                dst, _, src = op.rpartition(", ")
                imm = _parse_imm(src)
                if imm is None:
                    continue
                fm = FRAME_STORE_RE.match(dst)
                if fm:
                    width = PTR_SIZES[fm.group(1)]
                else:
                    width = reg_width(dst)
                    if width < 4:
                        continue
                raw = (imm & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
                printable = sum(1 for c in raw if is_printable(c))
                # require the immediate to look like text, not a constant
                if printable and (width == 1 or printable >= max(2, width // 2)):
                    if fm:
                        fn.stack_imm_stores += 1
                    fn.stack_imm_printable += printable
                    blob += raw.rstrip(b"\x00")
        fn.imm_blob = bytes(blob)

        if not fn.back_edges:
            return
        ranges = [(tgt, src) for src, tgt in fn.back_edges]
        for addr, _size, m, op in insns:
            if not any(lo <= addr <= hi for lo, hi in ranges):
                continue
            ops = op.split(", ")
            dst = ops[0]
            if m in XOR_OPS and len(ops) == 2:
                if ops[0] != ops[1]:
                    fn.loop_xor += 1
            elif m in SHIFT_OPS:
                fn.loop_shift += 1
            elif m in ARITH_OPS and (dst in REGS8 or dst.startswith("byte ptr")):
                fn.loop_arith8 += 1
            if "[" in dst and (m in STORE_OPS or m in XOR_OPS or m in ARITH_OPS):
                small = dst.startswith(("byte ptr", "word ptr"))
                vector = m.startswith(("movdq", "movup", "movap", "vmov"))
                if small or vector:
                    fn.loop_writes += 1
                    if m in XOR_OPS:
                        fn.loop_xor += 1  # in-place xor [mem], reg

    # ------------------------------------------------------------------ queries

    def function_containing(self, va: int) -> Function | None:
        if self._starts is None:
            self._starts = sorted(self.functions)
        i = bisect.bisect_right(self._starts, va) - 1
        while i >= 0:
            fn = self.functions[self._starts[i]]
            if fn.va <= va < fn.end:
                return fn
            if va - fn.va > MAX_FUNC_SIZE:
                break
            i -= 1
        return None

    def stack_string_candidates(self, threshold: int = 6) -> list[Function]:
        return sorted(
            (f for f in self.functions.values() if f.stack_string_score >= threshold),
            key=lambda f: -f.stack_string_score,
        )

    def decoder_candidates(self, limit: int = 25, threshold: float = 4.0) -> list[Function]:
        cands = [f for f in self.functions.values() if f.decoder_score >= threshold]
        cands.sort(key=lambda f: -f.decoder_score)
        return cands[:limit]
