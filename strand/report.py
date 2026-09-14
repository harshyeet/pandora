"""Human-readable terminal report."""

from __future__ import annotations

import os
import sys

from .analyze import Report

SECTIONS = [
    ("decoded", "DECODED STRINGS", "recovered by emulating decoding routines"),
    ("tight", "TIGHT STRINGS", "built on the stack and decoded in place"),
    ("stack", "STACK STRINGS", "assembled byte by byte in a stack frame"),
    ("xor", "XOR-ENCODED STRINGS", "found by single-byte XOR brute force"),
    ("static", "STATIC STRINGS", "plain strings in the file, ranked"),
]


class Style:
    def __init__(self, enabled: bool):
        self.on = enabled

    def _c(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.on else s

    def bold(self, s):
        return self._c("1", s)

    def dim(self, s):
        return self._c("2", s)

    def cyan(self, s):
        return self._c("36", s)

    def yellow(self, s):
        return self._c("33", s)

    def green(self, s):
        return self._c("32", s)


def use_color(stream) -> bool:
    return stream.isatty() and os.environ.get("NO_COLOR") is None
