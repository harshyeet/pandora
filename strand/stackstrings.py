"""Stack strings and tight strings.

A *stack string* is built one immediate at a time in a function's frame
(``mov byte [rbp-0x20], 'h'`` ...), so it never exists contiguously in the
file. A *tight string* is a stack string that is also decoded in place by a
loop before use.

Both are recovered the same way: emulate the function and snapshot the live
stack frame every time it calls out (to an import or another function) and
when it returns. A recovered string whose characters come from the function's
own immediates is a stack string; one that does not is a tight string.
"""

from __future__ import annotations

import logging
from collections import Counter

from .emulator import STACK_BASE, STACK_START, Emulator
from .strings import StringHit, extract

log = logging.getLogger(__name__)

RED_ZONE = 0x200
LEAF_WINDOW = 0x4000
MAX_WINDOW = 0x20000
MAX_SNAPSHOTS = 256


def _built_from_immediates(value: str, blob: bytes) -> bool:
    if not blob:
        return False
    need = Counter(value.encode("latin-1", "replace"))
    have = Counter(blob)
    covered = sum(min(n, have[c]) for c, n in need.items())
    return covered >= 0.9 * sum(need.values())


def extract_stack_strings(analysis, emu: Emulator, known: set[str], min_len: int = 4,
                          max_insns: int = 200_000, all_functions: bool = False) -> list[StringHit]:
    funcs = list(analysis.functions.values()) if all_functions else analysis.stack_string_candidates()
    out: list[StringHit] = []
    seen_global: set[str] = set()

    for fn in funcs:
        found: dict[tuple[str, str], int] = {}
        state = {"low": STACK_START, "snaps": 0, "seen": set()}

        def snapshot(e: Emulator, lo: int) -> None:
            if state["snaps"] >= MAX_SNAPSHOTS:
                return
            data = e.read(lo, STACK_START - lo)
            digest = hash(data)
            if digest in state["seen"]:
                return  # e.g. a loop calling out with an unchanged frame
            state["seen"].add(digest)
            state["snaps"] += 1
            for off, value, enc in extract(data, min_len):
                found.setdefault((value, enc), lo + off)

        def on_skip(e: Emulator, addr: int) -> None:
            # at a call boundary the stack pointer sits just below the caller's frame
            sp = e.sp
            if STACK_BASE <= sp < STACK_START:
                state["low"] = min(state["low"], sp)
                snapshot(e, max(STACK_BASE, sp - RED_ZONE))

        res = emu.run(fn.va, max_insns=max_insns, on_skip=on_skip)
        # final snapshot after return: the frame is gone from sp's point of view
        # but its bytes are still there; leaf functions never called out, so
        # fall back to a fixed window
        depth = max(STACK_START - state["low"], LEAF_WINDOW) + RED_ZONE
        snapshot(emu, max(STACK_BASE, STACK_START - min(depth, MAX_WINDOW)))
        if res.error:
            log.debug("stack emu %s stopped: %s at %#x", fn.label, res.error, res.stopped_at)

        values = list(found)
        for (value, enc), va in found.items():
            if value in known or value in seen_global:
                continue
            # drop partially built copies of a longer string from the same frame
            if any(value != other and value in other for other, _ in values):
                continue
            kind = "stack" if _built_from_immediates(value, fn.imm_blob) else "tight"
            seen_global.add(value)
            out.append(StringHit(value=value, kind=kind, encoding=enc, va=va, function=fn.va))
    return out
