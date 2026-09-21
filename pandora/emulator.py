"""Unicorn-based emulation of individual functions.

Design notes
------------
* The image is mapped once. Between runs only memory that can change is
  restored: the binary's writable sections, the top of the stack, the part
  of the heap that was handed out, and the zero page.
* Every import slot (ELF GOT entry / PE IAT entry) is overwritten with the
  address of a *thunk*: a ``ret`` (or ``ret N`` for 32-bit stdcall) in a
  dedicated region. A code hook on that region runs the matching Python
  handler from :mod:`pandora.apis`. That one mechanism covers ``call [iat]``,
  PLT stubs, ``mov rax,[got]; call rax`` and tail jumps alike.
* Internal functions are skipped by default (simulated ``ret`` with a zero
  return value) unless a run's policy asks to step into them. Block hooks are
  registered *per function start* rather than globally: Unicorn applies hook
  ranges when it translates code, so every other block runs at full speed.
* The first 64 KiB are mapped as zeroed memory, so uninitialised pointer
  arguments read zeros instead of aborting the run.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Callable, Iterable

from unicorn import (
    UC_ARCH_X86,
    UC_HOOK_BLOCK,
    UC_HOOK_CODE,
    UC_HOOK_MEM_WRITE,
    UC_MODE_32,
    UC_MODE_64,
    UC_PROT_ALL,
    Uc,
    UcError,
)
from unicorn import x86_const as X

from . import apis
from .binary import Binary

log = logging.getLogger(__name__)

PAGE = 0x1000
NULL_SIZE = 0x10000
HEAP_BASE = 0x60000000
HEAP_SIZE = 0x01000000
THUNK_BASE = 0x6F000000
THUNK_SIZE = 0x00100000
SENTINEL = 0x6F200000  # fake return address: reaching it ends the run
STACK_BASE = 0x6FE00000
STACK_SIZE = 0x00100000
STACK_TOP = STACK_BASE + STACK_SIZE
STACK_START = STACK_TOP - 0x2000  # leave room above for caller-pushed arguments
STACK_RESET = 0x40000  # bytes below STACK_TOP zeroed between runs

GPR64 = [X.UC_X86_REG_RAX, X.UC_X86_REG_RBX, X.UC_X86_REG_RCX, X.UC_X86_REG_RDX,
         X.UC_X86_REG_RSI, X.UC_X86_REG_RDI, X.UC_X86_REG_R8, X.UC_X86_REG_R9,
         X.UC_X86_REG_R10, X.UC_X86_REG_R11, X.UC_X86_REG_R12, X.UC_X86_REG_R13,
         X.UC_X86_REG_R14, X.UC_X86_REG_R15]
GPR32 = [X.UC_X86_REG_EAX, X.UC_X86_REG_EBX, X.UC_X86_REG_ECX, X.UC_X86_REG_EDX,
         X.UC_X86_REG_ESI, X.UC_X86_REG_EDI]


def page_down(x: int) -> int:
    return x & ~(PAGE - 1)


def page_up(x: int) -> int:
    return (x + PAGE - 1) & ~(PAGE - 1)


@dataclass
class RunResult:
    start: int
    stopped_at: int = 0
    error: str | None = None
    completed: bool = False
    skipped_calls: int = 0
    api_calls: list[str] = field(default_factory=list)


class Emulator:
    def __init__(self, binary: Binary, function_starts: Iterable[int]):
        self.binary = binary
        self.bits = binary.bits
        self.function_starts = set(function_starts)
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64 if self.bits == 64 else UC_MODE_32)
        if self.bits == 64:
            self.SP, self.IP, self.AX, self.BP = X.UC_X86_REG_RSP, X.UC_X86_REG_RIP, X.UC_X86_REG_RAX, X.UC_X86_REG_RBP
        else:
            self.SP, self.IP, self.AX, self.BP = X.UC_X86_REG_ESP, X.UC_X86_REG_EIP, X.UC_X86_REG_EAX, X.UC_X86_REG_EBP
        self.ptr = self.bits // 8
        self.mask = (1 << self.bits) - 1

        self._restore: list[tuple[int, bytes]] = []
        self._watched: set[int] = set()
        self._write_hook = None
        self._thunks: dict[int, str] = {}
        self._heap_next = HEAP_BASE

        # per-run state
        self.root = 0
        self.step_into: Callable[[int], bool] = lambda va: False
        self.on_block: Callable[["Emulator", int], None] | None = None
        self.on_skip: Callable[["Emulator", int], None] | None = None
        self.on_write: Callable[["Emulator", int, int], None] | None = None
        self.result = RunResult(0)

        self._map()
        for va in self.function_starts:
            self.uc.hook_add(UC_HOOK_BLOCK, self._hook_function, begin=va, end=va)
        self.uc.hook_add(UC_HOOK_CODE, self._hook_thunk, begin=THUNK_BASE, end=THUNK_BASE + THUNK_SIZE - 1)

    # ------------------------------------------------------------------ mapping

    def _map(self) -> None:
        uc = self.uc
        reserved = [
            (0, NULL_SIZE),
            (HEAP_BASE, HEAP_BASE + HEAP_SIZE),
            (THUNK_BASE, THUNK_BASE + THUNK_SIZE),
            (SENTINEL, SENTINEL + PAGE),
            (STACK_BASE, STACK_TOP),
        ]
        for lo, hi in reserved:
            uc.mem_map(lo, hi - lo, UC_PROT_ALL)

        pages: set[int] = set()
        for seg in self.binary.segments:
            for p in range(page_down(seg.va), page_up(seg.va + seg.size), PAGE):
                if any(lo <= p < hi for lo, hi in reserved):
                    log.warning("segment page %#x collides with emulator layout; skipped", p)
                    continue
                pages.add(p)
        for lo, hi in _runs(sorted(pages)):
            uc.mem_map(lo, hi - lo, UC_PROT_ALL)
        for seg in self.binary.segments:
            if seg.data:
                self._safe_write(seg.va, seg.data)
        for va, data in self.binary.patches:
            self._safe_write(va, data)

        # import slots -> thunks
        for i, (slot, name) in enumerate(sorted(self.binary.imports.items())):
            thunk = THUNK_BASE + i * 16
            if thunk >= THUNK_BASE + THUNK_SIZE:
                break
            self._thunks[thunk] = name
            nargs = apis.STDCALL_ARGS.get(name) if self.binary.fmt == "pe" and self.bits == 32 else None
            body = b"\xc3" if not nargs else b"\xc2" + (nargs * 4).to_bytes(2, "little")
            uc.mem_write(thunk, body)
            self._safe_write(slot, thunk.to_bytes(self.ptr, "little"))
        uc.mem_write(SENTINEL, b"\xc3")

        # Pristine copies of everything a run may legitimately change. Code is
        # mapped writable too, but self-modifying code is out of scope.
        writable: set[int] = set()
        for sec in self.binary.sections:
            if sec.writable:
                writable.update(p for p in range(page_down(sec.va), page_up(sec.va + sec.size), PAGE)
                                if p in pages)
        if self.binary.fmt == "raw":
            writable |= pages
        for lo, hi in _runs(sorted(writable)):
            self._restore.append((lo, bytes(uc.mem_read(lo, hi - lo))))

    def _safe_write(self, va: int, data: bytes) -> None:
        try:
            self.uc.mem_write(va, data)
        except UcError:
            log.debug("could not write %d bytes at %#x", len(data), va)

    def reset(self) -> None:
        uc = self.uc
        for lo, blob in self._restore:
            uc.mem_write(lo, blob)
        uc.mem_write(STACK_TOP - STACK_RESET, b"\x00" * STACK_RESET)
        uc.mem_write(0, b"\x00" * NULL_SIZE)
        if self._heap_next > HEAP_BASE:
            uc.mem_write(HEAP_BASE, b"\x00" * (self._heap_next - HEAP_BASE))
        self._heap_next = HEAP_BASE

    # ------------------------------------------------------------------ helpers

    def reg(self, r: int) -> int:
        return self.uc.reg_read(r)

    @property
    def sp(self) -> int:
        return self.uc.reg_read(self.SP)

    def read(self, va: int, n: int) -> bytes:
        try:
            return bytes(self.uc.mem_read(va, n))
        except UcError:
            # read as much as is mapped
            out = bytearray()
            a = va
            while a < va + n:
                chunk = min(PAGE - (a % PAGE), va + n - a)
                try:
                    out += self.uc.mem_read(a, chunk)
                except UcError:
                    break
                a += chunk
            return bytes(out)

    def write(self, va: int, data: bytes) -> None:
        """Write on behalf of an API stub (Unicorn hooks do not see these)."""
        self._safe_write(va, data)
        if self.on_write:
            self.on_write(self, va, len(data))

    def read_ptr(self, va: int) -> int:
        return int.from_bytes(self.read(va, self.ptr).ljust(self.ptr, b"\0"), "little")

    def read_cstr(self, va: int, limit: int = 0x10000) -> bytes:
        out = bytearray()
        while len(out) < limit:
            chunk = self.read(va + len(out), min(256, limit - len(out)))
            if not chunk:
                break
            nul = chunk.find(b"\x00")
            if nul >= 0:
                out += chunk[:nul]
                break
            out += chunk
        return bytes(out)

    def read_wstr(self, va: int, limit: int = 0x10000) -> bytes:
        out = bytearray()
        while len(out) < limit:
            c = self.read(va + len(out), 2)
            if len(c) < 2 or c == b"\x00\x00":
                break
            out += c
        return bytes(out)

    def alloc(self, size: int) -> int:
        size = max(16, min(size, 0x100000))
        p = self._heap_next
        if p + size > HEAP_BASE + HEAP_SIZE:
            return 0
        self._heap_next = (p + size + 15) & ~15
        return p

    def arg(self, i: int) -> int:
        """Argument *i* at a thunk entry (stack pointer points at the return address)."""
        abi = self.binary.abi
        if abi == "sysv":
            regs = [X.UC_X86_REG_RDI, X.UC_X86_REG_RSI, X.UC_X86_REG_RDX, X.UC_X86_REG_RCX, X.UC_X86_REG_R8, X.UC_X86_REG_R9]
            if i < 6:
                return self.reg(regs[i])
            return self.read_ptr(self.sp + 8 + 8 * (i - 6))
        if abi == "ms":
            regs = [X.UC_X86_REG_RCX, X.UC_X86_REG_RDX, X.UC_X86_REG_R8, X.UC_X86_REG_R9]
            if i < 4:
                return self.reg(regs[i])
            return self.read_ptr(self.sp + 0x28 + 8 * (i - 4))
        return self.read_ptr(self.sp + 4 + 4 * i)

    def _simulate_return(self, value: int) -> None:
        sp = self.sp
        ret = self.read_ptr(sp)
        self.uc.reg_write(self.SP, sp + self.ptr)
        self.uc.reg_write(self.AX, value & self.mask)
        self.uc.reg_write(self.IP, ret)

    # ------------------------------------------------------------------ hooks

    def _hook_write(self, uc, access, address, size, value, ud):
        if self.on_write:
            self.on_write(self, address, size)

    def _hook_watch(self, uc, address, size, ud):
        if self.on_block:
            self.on_block(self, address)

    def _hook_function(self, uc, address, size, ud):
        if self.on_block:
            self.on_block(self, address)
        if address != self.root and not self.step_into(address):
            if self.on_skip:
                self.on_skip(self, address)
            self.result.skipped_calls += 1
            self._simulate_return(0)

    def _hook_thunk(self, uc, address, size, ud):
        name = self._thunks.get(address)
        if name is None:
            return
        self.result.api_calls.append(name)
        if self.on_skip:
            self.on_skip(self, address)
        handler = apis.lookup(name)
        value = 0
        if handler is not None:
            try:
                value = handler(self)
            except Exception as e:  # a broken stub must never kill the run
                log.debug("api %s failed: %s", name, e)
        self.uc.reg_write(self.AX, value & self.mask)

    # ------------------------------------------------------------------ running

    def _install(self, watch: Iterable[int], need_write: bool) -> None:
        """Add hooks lazily and keep them for the emulator's lifetime.

        Unicorn decides which hooks apply to a block when it translates that
        block, and caches translations across runs: a hook added later would
        silently miss already-translated code. So hooks are only ever added,
        and the translation cache is flushed whenever that happens. Their
        callbacks are no-ops while no run has asked for them.
        """
        new = set(watch) - self._watched - self.function_starts
        for a in new:
            self.uc.hook_add(UC_HOOK_BLOCK, self._hook_watch, begin=a, end=a)
        self._watched |= new
        added = bool(new)
        if need_write and self._write_hook is None:
            self._write_hook = self.uc.hook_add(UC_HOOK_MEM_WRITE, self._hook_write)
            added = True
        if added:
            self.uc.ctl_flush_tb()

    def run(
        self,
        start: int,
        *,
        max_insns: int = 200_000,
        timeout_ms: int = 2000,
        step_into: Callable[[int], bool] | None = None,
        on_block=None,
        on_skip=None,
        on_write=None,
        watch: Iterable[int] = (),
    ) -> RunResult:
        """Emulate from *start* until it returns, faults, or exhausts its budget.

        ``on_block`` fires at function starts and at every address in *watch*;
        ``on_skip`` fires whenever a call is skipped or an import is invoked;
        ``on_write`` (if given) fires on every memory write.
        """
        self.reset()
        self.root = start
        self.step_into = step_into or (lambda va: False)
        self.on_block, self.on_skip, self.on_write = on_block, on_skip, on_write
        self.result = RunResult(start)

        self._install(watch, need_write=on_write is not None)

        for r in GPR64 if self.bits == 64 else GPR32:
            self.uc.reg_write(r, 0)
        sp = STACK_START - self.ptr
        self.uc.mem_write(sp, SENTINEL.to_bytes(self.ptr, "little"))
        self.uc.reg_write(self.SP, sp)
        self.uc.reg_write(self.BP, STACK_START)
        try:
            self.uc.emu_start(start, SENTINEL, timeout=timeout_ms * 1000, count=max_insns)
        except UcError as e:
            self.result.error = str(e)
        self.result.stopped_at = self.uc.reg_read(self.IP)
        self.result.completed = self.result.stopped_at == SENTINEL
        self.on_block = self.on_skip = self.on_write = None
        return self.result


def _runs(pages: list[int]):
    """Group sorted page addresses into contiguous (lo, hi) ranges."""
    if not pages:
        return
    lo = prev = pages[0]
    for p in pages[1:]:
        if p != prev + PAGE:
            yield lo, prev + PAGE
            lo = p
        prev = p
    yield lo, prev + PAGE
