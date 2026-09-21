"""Tagging and ranking.

Raw string extraction from a binary is mostly noise: section names, compiler
junk, random byte runs that happen to be printable. ``rank`` assigns each
string a score from two signals:

* **tags**: regex-based IOC and context detectors (URLs, IPs, registry keys,
  file paths, API names, ...), each with a weight;
* **text quality**: how much the string looks like something a human or a
  program would write, rather than random bytes.

Strings recovered by emulation get a bonus: something that was hidden on
purpose is interesting almost by definition.
"""

from __future__ import annotations

import math
import re
from collections import Counter

from .strings import StringHit

TAGS: list[tuple[str, re.Pattern[str], float]] = [
    ("url", re.compile(r"\b(?:https?|ftp|wss?)://[\w.-]+(?::\d+)?(?:/[^\s\"']*)?", re.I), 6.0),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{2,5})?\b"), 5.0),
    ("email", re.compile(r"\b[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,10}\b"), 4.0),
    ("registry", re.compile(r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)\\|\\(?:CurrentVersion|Run|RunOnce|Policies)\\?", re.I), 5.0),
    ("winpath", re.compile(r"\b[a-z]:\\[\w$ .-]{3,}|%(?:appdata|temp|userprofile|programdata|systemroot|windir|localappdata)%", re.I), 4.0),
    ("unixpath", re.compile(r"(?:^|\s)/(?:etc|tmp|var|usr|home|dev|proc|bin|root|opt)/[\w./-]*"), 3.5),
    ("pipe_mutex", re.compile(r"\\\\\.\\pipe\\|Global\\|Local\\", re.I), 4.0),
    ("useragent", re.compile(r"Mozilla/\d|User-Agent|curl/|Wget/", re.I), 4.0),
    ("domain", re.compile(r"\b(?:[a-z0-9-]{2,63}\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|onion|co|me|tk|su|cc|pw)\b", re.I), 3.0),
    ("crypto", re.compile(r"\b(?:bitcoin|monero|wallet|BEGIN (?:RSA |EC )?(?:PUBLIC|PRIVATE) KEY|ransom|decrypt|encrypt)", re.I), 4.0),
    ("command", re.compile(r"\b(?:cmd(?:\.exe)?\s*/c|powershell|bash\s+-c|/bin/sh|schtasks|vssadmin|wmic|rundll32|regsvr32|chmod\s+\+x|crontab)\b", re.I), 4.5),
    ("guid", re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", re.I), 2.0),
    ("base64", re.compile(r"^(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$"), 1.5),
    ("format", re.compile(r"%(?:\d+)?(?:l{0,2}|h)?[sdiuxXp]"), 0.5),
    ("exe", re.compile(r"\b[\w-]+\.(?:exe|dll|sys|bat|ps1|vbs|scr|so|sh)\b", re.I), 2.5),
]

WIN_API = re.compile(
    r"^(?:Nt|Zw|Rtl|Virtual|Create|Open|Write|Read|Reg|Internet|Http|WinHttp|Crypt|Load|Get|Set|Shell|Find|Process|Thread|Heap|Wsa|WSA)"
    r"[A-Z][A-Za-z0-9]+(?:A|W|Ex|ExA|ExW)?$"
)

NOISE = re.compile(
    r"^(?:\.[a-z_.]+|GCC: .*|GLIBC_[\d.]+|_+[A-Za-z0-9_]*|[A-Z]{1,3}[\d]?|.*\$\$.*|"
    r"(\w)\1{3,})$"
)

COMMON_BIGRAMS = set(
    "th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur".split()
)


def tags_for(value: str) -> list[str]:
    tags = [name for name, rx, _ in TAGS if rx.search(value)]
    if WIN_API.match(value):
        tags.append("winapi")
    return tags


def _entropy(s: str) -> float:
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def text_quality(s: str) -> float:
    """Roughly 0 (random bytes) to 1 (natural text / identifiers)."""
    if not s:
        return 0.0
    n = len(s)
    alpha = sum(ch.isalpha() for ch in s) / n
    alnum_space = sum(ch.isalnum() or ch in " ._-/\\:%" for ch in s) / n
    low = s.lower()
    pairs = [low[i : i + 2] for i in range(n - 1)]
    bigram = sum(p in COMMON_BIGRAMS for p in pairs) / max(1, len(pairs))
    vowels = sum(ch in "aeiou" for ch in low) / max(1, sum(ch.isalpha() for ch in low))
    vowel_ok = 1.0 if 0.2 <= vowels <= 0.6 else 0.4
    case_flips = sum(1 for a, b in zip(s, s[1:]) if a.isalpha() and b.isalpha() and a.islower() and b.isupper())
    flip_penalty = min(1.0, case_flips / max(1, n / 6))
    q = 0.35 * alnum_space + 0.2 * alpha + 0.3 * min(1.0, bigram * 3) + 0.15 * vowel_ok
    q -= 0.25 * flip_penalty
    if n >= 8 and _entropy(s) > 4.2 and bigram < 0.05:
        q -= 0.3
    return max(0.0, min(1.0, q))


# toolchain / loader metadata that is never interesting on its own
METADATA = re.compile(
    r"@@?GLIBC|@GLIBC_|^_ITM_|^__gmon_start__$|^/lib(?:64)?/ld-linux|^ld-linux|^lib[\w+-]+\.so(?:\.\d+)*$|"
    r"^GNU$|^\.(?:text|data|rdata|bss|reloc|pdata|xdata|idata|edata|tls|CRT)\b"
)
METADATA_SECTIONS = {".dynstr", ".dynsym", ".gnu.version", ".gnu.version_r", ".gnu.hash", ".hash",
                     ".interp", ".note.gnu.property", ".note.gnu.build-id", ".note.ABI-tag"}


def is_junk(s: str) -> bool:
    """Repetitive byte runs that happen to be printable (padding, tables, XOR noise)."""
    if len(s) < 6:
        return False
    top = Counter(s).most_common(1)[0][1]
    return top / len(s) > 0.4 or len(set(s)) <= 2


KIND_BONUS = {"static": 0.0, "stack": 3.0, "tight": 4.0, "decoded": 4.0, "xor": 3.0}


def score(hit: StringHit) -> float:
    v = hit.value.strip()
    if NOISE.match(v) or is_junk(v):
        return 0.0
    hit.tags = tags_for(v)
    s = 4.0 * text_quality(v)
    s += min(len(v), 40) / 20.0
    s += sum(w for name, _, w in TAGS if name in hit.tags)
    if "winapi" in hit.tags:
        s += 1.5
    s += KIND_BONUS.get(hit.kind, 0.0)
    if hit.kind == "static" and (METADATA.search(v) or hit.section in METADATA_SECTIONS):
        s = min(s, 1.0)
    return round(s, 2)


# Emulated output below this score is almost always noise from a routine that
# was not really a string decoder; static strings are kept regardless.
MIN_EMULATED_SCORE = 6.0


def rank(hits: list[StringHit]) -> list[StringHit]:
    kept = []
    for h in hits:
        h.score = score(h)
        if h.kind != "static" and h.score < MIN_EMULATED_SCORE:
            continue
        kept.append(h)
    return sorted(kept, key=lambda h: -h.score)
