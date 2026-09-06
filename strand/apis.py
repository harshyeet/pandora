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


def _memcpy(e):
    dst, src, n = e.arg(0), e.arg(1), e.arg(2)
    if n and n < 0x1000000:
        e.write(dst, e.read(src, n))
    return dst


def _memset(e):
    dst, c, n = e.arg(0), e.arg(1), e.arg(2)
    if n and n < 0x1000000:
        e.write(dst, bytes([c & 0xFF]) * n)
    return dst


def _strlen(e):
    return len(e.read_cstr(e.arg(0)))


def _wcslen(e):
    return len(e.read_wstr(e.arg(0))) // 2


def _strcpy(e):
    dst, src = e.arg(0), e.arg(1)
    e.write(dst, e.read_cstr(e.arg(1)) + b"\x00")
    return dst


def _strncpy(e):
    dst, src, n = e.arg(0), e.arg(1), e.arg(2)
    s = e.read_cstr(src, limit=n)
    e.write(dst, (s + b"\x00" * n)[:n])
    return dst


def _strcat(e):
    dst = e.arg(0)
    cur = e.read_cstr(dst)
    e.write(dst + len(cur), e.read_cstr(e.arg(1)) + b"\x00")
    return dst


def _strdup(e):
    s = e.read_cstr(e.arg(0)) + b"\x00"
    p = e.alloc(len(s))
    e.write(p, s)
    return p


def _arg_alloc(index: int) -> Handler:
    return lambda e: e.alloc(e.arg(index))


def _const(value: int) -> Handler:
    return lambda e: value


HANDLERS: dict[str, Handler] = {
    # C runtime
    "malloc": _malloc,
    "calloc": _calloc,
    "realloc": _realloc,
    "free": _const(0),
    "memcpy": _memcpy,
    "memmove": _memcpy,
    "__memcpy_chk": _memcpy,
    "__memmove_chk": _memcpy,
    "memset": _memset,
    "__memset_chk": _memset,
    "strlen": _strlen,
    "wcslen": _wcslen,
    "strcpy": _strcpy,
    "__strcpy_chk": _strcpy,
    "strncpy": _strncpy,
    "strcat": _strcat,
    "strdup": _strdup,
    "_strdup": _strdup,
    "__strdup": _strdup,
    "_Znwm": _malloc,
    "_Znam": _malloc,
    "_Znwj": _malloc,
    "_Znaj": _malloc,
    "??2@YAPEAX_K@Z": _malloc,
    "??_U@YAPEAX_K@Z": _malloc,
    # Win32
    "GetProcessHeap": _const(0x0BAD0000),
    "HeapAlloc": _arg_alloc(2),
    "HeapFree": _const(1),
    "VirtualAlloc": _arg_alloc(1),
    "VirtualFree": _const(1),
    "LocalAlloc": _arg_alloc(1),
    "GlobalAlloc": _arg_alloc(1),
    "LocalFree": _const(0),
    "GlobalFree": _const(0),
    "RtlMoveMemory": _memcpy,
    "RtlCopyMemory": _memcpy,
    "lstrlenA": _strlen,
    "lstrlenW": _wcslen,
    "lstrcpyA": _strcpy,
    "lstrcatA": _strcat,
    "GetModuleHandleA": lambda e: e.binary.image_base,
    "GetModuleHandleW": lambda e: e.binary.image_base,
    "LoadLibraryA": _const(0x0BAD1000),
    "LoadLibraryW": _const(0x0BAD1000),
    "GetLastError": _const(0),
}

STDCALL_ARGS: dict[str, int] = {
    "GetProcessHeap": 0,
    "HeapAlloc": 3,
    "HeapFree": 3,
    "VirtualAlloc": 4,
    "VirtualFree": 3,
    "LocalAlloc": 2,
    "GlobalAlloc": 2,
    "LocalFree": 1,
    "GlobalFree": 1,
    "RtlMoveMemory": 3,
    "lstrlenA": 1,
    "lstrlenW": 1,
    "lstrcpyA": 2,
    "lstrcatA": 2,
    "GetModuleHandleA": 1,
    "GetModuleHandleW": 1,
    "LoadLibraryA": 1,
    "LoadLibraryW": 1,
    "GetProcAddress": 2,
    "Sleep": 1,
    "GetLastError": 0,
    "ExitProcess": 1,
    "CloseHandle": 1,
    "MultiByteToWideChar": 6,
    "WideCharToMultiByte": 8,
}


def lookup(name: str) -> Handler | None:
    if name in HANDLERS:
        return HANDLERS[name]
    base = name.split("@")[0]  # strip ELF symbol versions such as memcpy@GLIBC_2.14
    return HANDLERS.get(base) or HANDLERS.get(base.lstrip("_"))
