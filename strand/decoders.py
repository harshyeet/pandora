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

    def _run(self, start: int, decoder: int, ret_to_site: dict[int, int],
             stop_after_first: bool) -> set[int]:
        """Emulate from *start*, capturing every invocation of *decoder*.

        Returns the set of call sites whose decoder invocation completed.
        """
        stack: list[Capture] = []
        done: set[int] = set()
        emu = self.emu

        def on_block(e: Emulator, addr: int) -> None:
            if addr == decoder:
                stack.append(Capture(ret=e.read_ptr(e.sp), entry_sp=e.sp))
            elif stack and addr == stack[-1].ret and e.sp > stack[-1].entry_sp:
                cap = stack.pop()
                site = ret_to_site.get(cap.ret, cap.ret)
                self._strings_from(cap, decoder, site)
                done.add(site)
                if stop_after_first and not stack:
                    e.uc.emu_stop()

        def on_write(e: Emulator, addr: int, size: int) -> None:
            if not stack:
                return
            cap = stack[-1]
            if STACK_BASE <= addr < STACK_TOP and addr < cap.entry_sp:
                return  # the decoder's own locals
            cap.writes.append((addr, size))

        emu.run(
            start,
            max_insns=self.max_insns,
            step_into=lambda va: va == decoder or bool(stack),
            on_block=on_block,
            on_write=on_write,
            watch=ret_to_site,  # return addresses: where each invocation ends
        )
        return done

    def _backtrack_start(self, caller, callsite: int) -> int:
        if caller is None:
            return callsite
        insns = self.analysis.disasm(caller)
        idx = next((i for i, ins in enumerate(insns) if ins.address == callsite), None)
        if idx is None:
            return callsite
        start = idx
        while start > 0 and idx - start < BACKTRACK_INSNS:
            prev = insns[start - 1].mnemonic
            if prev in FLOW_BREAKS or prev.startswith(("j", "loop")):
                break
            start -= 1
        return insns[start].address

    def run_decoder(self, dec) -> None:
        if not dec.xrefs:
            return
        ret_to_site = {site + size: site for site, size in dec.xrefs}
        by_caller: dict[int | None, list[int]] = {}
        for site, _ in dec.xrefs:
            caller = self.analysis.function_containing(site)
            by_caller.setdefault(caller.va if caller else None, []).append(site)

        reached: set[int] = set()
        for caller_va in by_caller:
            if caller_va is None or caller_va == dec.va:
                continue
            reached |= self._run(caller_va, dec.va, ret_to_site, stop_after_first=False)

        for caller_va, sites in by_caller.items():
            caller = self.analysis.functions.get(caller_va) if caller_va else None
            for site in sites:
                if site in reached:
                    continue
                start = self._backtrack_start(caller, site)
                log.debug("call-site emulation of %#x from %#x", site, start)
                self._run(start, dec.va, ret_to_site, stop_after_first=True)


def extract_decoded(analysis, emu: Emulator, known: set[str], min_len: int = 4,
                    max_insns: int = 200_000, limit: int = 25) -> tuple[list[StringHit], list]:
    runner = DecoderRunner(analysis, emu, min_len, max_insns)
    decoders = analysis.decoder_candidates(limit=limit)
    for dec in decoders:
        log.debug("decoder candidate %s score=%.1f xrefs=%d", dec.label, dec.decoder_score, len(dec.xrefs))
        runner.run_decoder(dec)

    out: list[StringHit] = []
    seen: set[str] = set()
    for hit in runner.results:
        if hit.value in known or hit.value in seen:
            continue
        seen.add(hit.value)
        out.append(hit)
    return out, decoders
