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
