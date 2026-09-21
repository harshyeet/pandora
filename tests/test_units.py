"""Unit tests for the pieces that do not need a compiled corpus."""

import json

import pytest

from pandora import rank
from pandora.binary import UnsupportedBinary, load
from pandora.cli import main
from pandora.decoders import _merge
from pandora.stackstrings import _built_from_immediates
from pandora.strings import StringHit, extract
from pandora.xorscan import _table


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


def test_ranking_prefers_iocs_over_noise():
    hits = [StringHit(v, "static", "ascii") for v in ["xK3!qP", "AAAAAAAA", "http://a.example.net/x"]]
    ranked = rank.rank(hits)
    assert ranked[0].value == "http://a.example.net/x"
    assert next(h for h in ranked if h.value == "AAAAAAAA").score == 0


def test_low_quality_emulated_strings_dropped():
    junk = StringHit("\\000", "decoded", "ascii")
    good = StringHit("cmd.exe", "decoded", "ascii")
    assert [h.value for h in rank.rank([junk, good])] == ["cmd.exe"]


def test_xor_table_keeps_nul():
    t = _table(0x41)
    assert t[0] == 0 and t[ord("h") ^ 0x41] == ord("h")
    assert ("A\x00B\x00".encode("latin-1")).translate(_table(1)) == b"@\x00C\x00"


def test_merge_ranges():
    assert _merge([(10, 2), (12, 3), (20, 1), (0, 1)]) == [(0, 1), (10, 15), (20, 21)]


def test_immediate_classification():
    assert _built_from_immediates("hello", b"lehol")
    assert not _built_from_immediates("hello", b"\x32\x3f\x36\x36\x35")


def test_raw_needs_arch(tmp_path):
    p = tmp_path / "blob.bin"
    p.write_bytes(b"\x90" * 16)
    with pytest.raises(UnsupportedBinary):
        load(str(p))
    assert load(str(p), raw_arch=64).fmt == "raw"


def test_raw_shellcode_stack_string(tmp_path):
    # push-free stack string: mov dword [rsp-0x10], 'evil'; mov dword [rsp-0xc], '.com'; ret
    code = bytes.fromhex("c74424f06576696c c74424f42e636f6d c64424f800 c3")
    p = tmp_path / "sc.bin"
    p.write_bytes(code)
    from pandora.analyze import Options, analyze

    r = analyze(str(p), Options(raw_arch=64, modes=("stack",)))
    assert "evil.com" in {s.value for s in r.strings}


def test_cli_json_and_yara(tmp_path, capsys, corpus):
    path = corpus["rolling-O0"]
    yar = tmp_path / "r.yar"
    assert main([path, "--json", "--yara", str(yar)]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["format"] == "elf" and doc["decoders"]
    assert any(s["kind"] == "decoded" for s in doc["strings"])
    rule = yar.read_text()
    assert rule.startswith("rule pandora_rolling_O0") and "uint32(0) == 0x464c457f" in rule
    assert "http://update.evil-cdn.net/gate.php" in rule  # listed as hidden metadata


def test_cli_rejects_unknown_pass(capsys, corpus):
    assert main([corpus["plain-O0"], "--only", "static,bogus"]) == 2
