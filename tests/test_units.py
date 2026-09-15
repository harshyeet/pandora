"""Unit tests for the pieces that do not need a compiled corpus."""

import json

import pytest

from strand import rank
from strand.binary import UnsupportedBinary, load
from strand.cli import main
from strand.decoders import _merge
from strand.stackstrings import _built_from_immediates
from strand.strings import StringHit, extract
from strand.xorscan import _table


def test_extract_ascii_and_utf16():
    data = b"\x00\x01hello world\x00\xff" + "wide string".encode("utf-16le") + b"\x00\x00ab"
    found = {(v, e) for _, v, e in extract(data, 4)}
    assert ("hello world", "ascii") in found
    assert ("wide string", "utf-16le") in found
    assert not any(v == "ab" for v, _ in found)


@pytest.mark.parametrize(
    "value,tag",
    [
        ("http://evil.example.com/a.php", "url"),
        ("10.0.13.37:8080", "ipv4"),
        ("HKEY_LOCAL_MACHINE\\Software\\x", "registry"),
        ("C:\\Windows\\Temp\\a.exe", "winpath"),
        ("%APPDATA%\\x", "winpath"),
        ("\\\\.\\pipe\\msagent_12", "pipe_mutex"),
        ("cmd.exe /c whoami", "command"),
        ("VirtualAllocEx", "winapi"),
        ("ops@example.org", "email"),
    ],
)
def test_tags(value, tag):
    assert tag in rank.tags_for(value)


@pytest.mark.parametrize("value", ["puts@GLIBC_2.2.5", "U:\\ZQ^", "999.1.1.1"])
def test_tag_false_positives(value):
    tags = rank.tags_for(value)
    assert "email" not in tags and "winpath" not in tags and "ipv4" not in tags
