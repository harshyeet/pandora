"""Human-readable terminal report."""

from __future__ import annotations

import os
import sys

from .analyze import Report

SECTIONS = [
    ("decoded", "DECODED STRINGS", "recovered by emulating decoding routines"),
    ("tight", "TIGHT STRINGS", "built on the stack and decoded in place"),
    ("stack", "STACK STRINGS", "assembled byte by byte in a stack frame"),
    ("xor", "XOR-ENCODED STRINGS", "found by single-byte XOR brute force"),
    ("static", "STATIC STRINGS", "plain strings in the file, ranked"),
]


class Style:
    def __init__(self, enabled: bool):
        self.on = enabled

    def _c(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.on else s

    def bold(self, s):
        return self._c("1", s)

    def dim(self, s):
        return self._c("2", s)

    def cyan(self, s):
        return self._c("36", s)

    def yellow(self, s):
        return self._c("33", s)

    def green(self, s):
        return self._c("32", s)


def use_color(stream) -> bool:
    return stream.isatty() and os.environ.get("NO_COLOR") is None


def render(report: Report, *, top: int = 40, show_all: bool = False, color: bool | None = None) -> str:
    st = Style(use_color(sys.stdout) if color is None else color)
    out: list[str] = []
    out.append(st.bold(f"pandora · {report.path}"))
    meta = f"{report.fmt.upper()} {report.bits}-bit"
    if report.n_functions:
        meta += f" · {report.n_functions} functions"
    if report.timings:
        meta += " · " + ", ".join(f"{k} {v:.2f}s" for k, v in report.timings.items())
    out.append(st.dim(meta))

    if report.decoders:
        out.append("")
        out.append(st.bold("DECODER CANDIDATES"))
        for f in report.decoders[:10]:
            out.append(f"  {f.va:#012x}  {f.label:<28} score {f.decoder_score:5.1f}  xrefs {len(f.xrefs)}")

    for kind, title, blurb in SECTIONS:
        items = report.of_kind(kind)
        if not items:
            continue
        shown = items if show_all or kind != "static" else items[:top]
        out.append("")
        out.append(st.bold(f"{title} ({len(items)})") + "  " + st.dim(blurb))
        for h in shown:
            loc = ""
            if kind == "decoded" and h.callsite is not None:
                loc = f"call {h.callsite:#x} → {h.function:#x}"
            elif kind in ("stack", "tight") and h.function is not None:
                loc = f"in {h.function:#x}"
            elif kind == "xor":
                loc = f"key {h.xor_key:#04x} @ {h.va:#x}" if h.va else f"key {h.xor_key:#04x}"
            elif h.va is not None:
                loc = f"{h.va:#x} {h.section or ''}".strip()
            elif h.offset is not None:
                loc = f"off {h.offset:#x}"
            tags = st.yellow(" [" + ",".join(h.tags) + "]") if h.tags else ""
            enc = st.dim(" (utf16)") if h.encoding == "utf-16le" else ""
            value = h.value if len(h.value) <= 160 else h.value[:157] + "..."
            out.append(f"  {st.dim(f'{h.score:5.1f}')}  {st.green(value)}{enc}{tags}  {st.dim(loc)}")
        if len(shown) < len(items):
            out.append(st.dim(f"  ... {len(items) - len(shown)} more (use --all)"))
    return "\n".join(out) + "\n"
