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


def xor_scan(binary, known: set[str], min_len: int = 6) -> list[StringHit]:
    out: list[StringHit] = []
    seen: set[str] = set(known)
    for sec in binary.sections:
        if sec.executable or sec.file_size == 0 or sec.file_size > MAX_SECTION:
            continue
        if sec.name in METADATA_SECTIONS:
            continue
        data = binary.section_bytes(sec)
        for key in range(1, 256):
            for off, value, enc in extract(data.translate(_table(key)), min_len):
                if _check(value, enc, off, data, seen, known, min_len) is None:
                    continue
                seen.add(value)
                out.append(
                    StringHit(value=value, kind="xor", encoding=enc, offset=sec.offset + off,
                              va=sec.va + off, section=sec.name, xor_key=key)
                )
    return out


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


def _check(value, enc, off, data, seen, known, min_len):
    if value in seen or not MAYBE_IOC.search(value):
        return None
    tags = [t for t in tags_for(value) if t in STRONG_TAGS]
    if not tags or is_junk(value):
        return None
    # url/ip/registry/pipe patterns are specific enough on their own; looser tags
    # (email, paths, commands) also have to read like text
    if not set(tags) & SELF_EVIDENT and text_quality(value) < 0.5:
        return None
    # plaintext XORed with 0x20 is a case-swapped copy of itself: if the
    # original bytes already carry the same kind of IOC, it was never hidden
    width = len(value) * (2 if enc == "utf-16le" else 1)
    orig = data[off : off + width].decode("latin-1")
    if enc == "utf-16le":
        orig = orig[::2]
    if set(tags) & set(tags_for(orig)):
        return None
    # a decoder already recovered this (the blob is just followed by other
    # bytes that XOR into junk): don't report it twice
    if any(k in value for k in known if len(k) >= min_len):
        return None
    return tags
