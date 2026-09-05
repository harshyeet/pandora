"""Minimal implementations of the library / OS functions decoders tend to use.

Each handler receives the ``Emulator`` and returns the value placed in the
return register. ``STDCALL_ARGS`` lists Win32 APIs whose callee cleans the
stack, so 32-bit thunks for them end in ``ret N``.
"""

from __future__ import annotations

from typing import Callable

Handler = Callable[["object"], int]


def _malloc(e):
    return e.alloc(e.arg(0))


def _calloc(e):
    return e.alloc(e.arg(0) * e.arg(1))


def _realloc(e):
    old, size = e.arg(0), e.arg(1)
    new = e.alloc(size)
    if old:
        e.write(new, e.read(old, min(size, 0x10000)))
    return new
