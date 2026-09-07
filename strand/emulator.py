"""Unicorn-based emulation of individual functions.

Design notes
------------
* The image is mapped once. Between runs only memory that can change is
  restored: the binary's writable sections, the top of the stack, the part
  of the heap that was handed out, and the zero page.
* Every import slot (ELF GOT entry / PE IAT entry) is overwritten with the
  address of a *thunk*: a ``ret`` (or ``ret N`` for 32-bit stdcall) in a
  dedicated region. A code hook on that region runs the matching Python
  handler from :mod:`strand.apis`. That one mechanism covers ``call [iat]``,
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
