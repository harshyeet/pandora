"""Decoded strings: find decoding routines and run them at every call site.

For each decoder candidate (see :meth:`Analysis.decoder_candidates`):

1. *Caller emulation.* Each function that calls the decoder is emulated from
   its start. Other calls are skipped, but calls to the decoder are stepped
   into. While the decoder runs, every memory write outside its own stack
   frame is recorded; when it returns, the written ranges are read back and
   scanned for strings.
2. *Call-site emulation.* Call sites that step 1 never reached (because they
   sit on a branch the emulated path did not take) are emulated again from a
   few instructions before the call, which is usually enough to set up the
   arguments (``lea rdi, [rip+blob]; mov esi, 0x1c; call decode``).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from .emulator import STACK_BASE, STACK_START, STACK_TOP, Emulator
from .rank import tags_for
from .strings import StringHit, extract
from .xorscan import STRONG_TAGS

log = logging.getLogger(__name__)

BACKTRACK_INSNS = 24
TEXT_RATIO = 0.75
FLOW_BREAKS = {"call", "ret", "jmp", "retn", "int3", "hlt"}


@dataclass
class Capture:
    ret: int
    entry_sp: int
    writes: list[tuple[int, int]] = field(default_factory=list)


def _merge(writes: list[tuple[int, int]], gap: int = 1) -> list[tuple[int, int]]:
    spans = sorted((a, a + n) for a, n in writes)
    merged: list[list[int]] = []
    for lo, hi in spans:
        if merged and lo <= merged[-1][1] + gap:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    return [(lo, hi) for lo, hi in merged]


class DecoderRunner:
    def __init__(self, analysis, emu: Emulator, min_len: int, max_insns: int):
        self.analysis = analysis
        self.emu = emu
        self.min_len = min_len
        self.max_insns = max_insns
        self.results: list[StringHit] = []

    def _strings_from(self, cap: Capture, decoder: int, callsite: int) -> None:
        emu = self.emu
        spans = []
        for lo, hi in _merge(cap.writes):
            hi = min(hi, lo + 0x10000)
            spans.append((lo, emu.read(lo, hi - lo)))
        total = sum(len(d) for _, d in spans)
        if not total:
            return
        # A string decoder writes text (plus NULs); a hash, cipher or compressor
        # writes noise. Score the whole invocation, not each string, so random
        # output cannot leak through as short "strings".
        texty = sum(sum(1 for c in d if 0x20 <= c <= 0x7E or c in (0, 9, 10, 13)) for _, d in spans)
        noisy = texty / total < TEXT_RATIO
        for lo, data in spans:
            for off, value, enc in extract(data, self.min_len):
                if noisy and not (set(tags_for(value)) & STRONG_TAGS):
                    continue
                self.results.append(
                    StringHit(value=value, kind="decoded", encoding=enc, va=lo + off,
                              function=decoder, callsite=callsite)
                )
