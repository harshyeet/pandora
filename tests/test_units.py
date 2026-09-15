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
