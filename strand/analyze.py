"""The analysis pipeline: load -> static -> emulate -> xor scan -> rank."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field

from . import binary as binmod
from .decoders import extract_decoded
from .disasm import Analysis, Function
from .emulator import Emulator
from .rank import rank
from .stackstrings import extract_stack_strings
from .strings import StringHit, static_strings
from .xorscan import xor_scan

log = logging.getLogger(__name__)

ALL_MODES = ("static", "stack", "decoded", "xor")


@dataclass
class Options:
    min_len: int = 4
    modes: tuple[str, ...] = ALL_MODES
    max_insns: int = 200_000
    all_functions: bool = False
    decoder_limit: int = 25
    raw_arch: int | None = None


@dataclass
class Report:
    path: str
    fmt: str
    bits: int
    n_functions: int = 0
    strings: list[StringHit] = field(default_factory=list)
    decoders: list[Function] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)

    def of_kind(self, *kinds: str) -> list[StringHit]:
        return [s for s in self.strings if s.kind in kinds]

    def to_dict(self) -> dict:
        return {
            "file": self.path,
            "format": self.fmt,
            "bits": self.bits,
            "functions": self.n_functions,
            "decoders": [
                {"va": f.va, "name": f.label, "score": round(f.decoder_score, 2), "xrefs": len(f.xrefs)}
                for f in self.decoders
            ],
            "timings": {k: round(v, 3) for k, v in self.timings.items()},
            "strings": [s.to_dict() for s in self.strings],
        }


def analyze(path: str, opts: Options | None = None) -> Report:
    opts = opts or Options()
    b = binmod.load(path, raw_arch=opts.raw_arch)
    report = Report(path=path, fmt=b.fmt, bits=b.bits)

    def timed(name):
        class _T:
            def __enter__(self):
                self.t = time.perf_counter()

            def __exit__(self, *a):
                report.timings[name] = time.perf_counter() - self.t

        return _T()

    hits: list[StringHit] = []
    with timed("static"):
        static = static_strings(b, opts.min_len)
    known = {s.value for s in static}
    if "static" in opts.modes:
        hits += static

    if {"stack", "decoded"} & set(opts.modes):
        with timed("disasm"):
            an = Analysis(b)
        report.n_functions = len(an.functions)
        emu = Emulator(b, set(an.functions))
        if "stack" in opts.modes:
            with timed("stack"):
                stack = extract_stack_strings(
                    an, emu, known, opts.min_len, opts.max_insns, opts.all_functions
                )
            hits += stack
            known |= {s.value for s in stack}
        if "decoded" in opts.modes:
            with timed("decoded"):
                decoded, decoders = extract_decoded(
                    an, emu, known, opts.min_len, opts.max_insns, opts.decoder_limit
                )
            hits += decoded
            known |= {s.value for s in decoded}
            report.decoders = decoders

    if "xor" in opts.modes:
        with timed("xor"):
            hits += xor_scan(b, known, max(opts.min_len, 6))

    report.strings = rank(hits)
    return report
