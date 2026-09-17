"""Build the test corpus.

Each sample is a small C program that hides strings with one technique. The
secrets are encrypted here, at build time, so the plaintext never appears in
the compiled binary. That lets the tests assert two things: the secret is
absent from static strings, and strand recovers it with the expected pass.

Run directly to build into ./tests/bin:  python tests/samples.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

# ------------------------------------------------------------------ secrets

ROLLING_SECRETS = {
    "url": "http://update.evil-cdn.net/gate.php",
    "runkey": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "fmt": "beacon interval %d ms",
    "lock": "/tmp/.cache/x11-lock",  # only decoded on a branch the emulator does not take
}
STACK_SECRETS = {
    "ps": "powershell -nop -w hidden",
    "drop": "C:\\Users\\Public\\svc.exe",
}
TIGHT_SECRET = "185.220.101.47:4444"
TIGHT_KEY = 0x5A
XOR_SECRET = "http://198.51.100.23/payload.bin"
XOR_KEY = 0x41
PE_SECRET = "\\\\.\\pipe\\strand_test"
PE_KEY = 0x37
WIDE_SECRET = "HKCU\\Software\\strand\\cfg"
PLAIN_STRINGS = ["usage: plain <file>", "could not open %s"]


def rolling(data: bytes, key: int) -> bytes:
    out = bytearray()
    for b in data:
        out.append(b ^ key)
        key = (key * 31 + 17) & 0xFF
    return bytes(out)


def carray(data: bytes) -> str:
    return "{" + ", ".join(f"0x{b:02x}" for b in data) + "}"


def cchar(c: str) -> str:
    return {"\\": "'\\\\'", "'": "'\\''"}.get(c, f"'{c}'")
