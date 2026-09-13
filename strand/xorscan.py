"""Brute-force single-byte XOR over data sections.

Emulation only finds strings whose decoder we could run. As a cheap, complementary
pass, every non-executable section is XORed with each key 1..255 and scanned
for strings. Random XOR output is full of short printable junk, so only
results that carry a high-confidence IOC tag are kept.
"""

from __future__ import annotations

import re

from .rank import METADATA_SECTIONS, is_junk, tags_for, text_quality
from .strings import StringHit, extract

STRONG_TAGS = {"url", "ipv4", "registry", "winpath", "unixpath", "pipe_mutex", "useragent", "command"}
# Cheap single-regex gate run before the full tagger: any strong IOC contains one of these.
MAYBE_IOC = re.compile(
    r"://|\\|/(?:etc|tmp|var|usr|home|dev|proc|bin|root|opt)/|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d|"
    r"mozilla|user-agent|curl/|wget/|cmd|powershell|bash|schtasks|vssadmin|wmic|rundll32|regsvr32|chmod|crontab",
    re.I,
)
SELF_EVIDENT = {"url", "ipv4", "registry", "pipe_mutex"}
MAX_SECTION = 8 * 1024 * 1024


def _table(key: int) -> bytes:
    """XOR translation table that leaves NUL bytes alone.

    NULs in a file are nearly always padding or terminators rather than
    ciphertext; XORing them would glue a run of the key byte onto every string.
    Keeping them as NUL also keeps UTF-16 plaintext (whose zero high bytes were
    encrypted to *key*) decodable, since key ^ key == 0 is untouched.
    """
    t = bytearray(b ^ key for b in range(256))
    t[0] = 0
    return bytes(t)
