"""Generate a starter YARA rule from a report.

Only *static* strings can be matched in the file as-is. Strings recovered by
emulation are listed in the rule's metadata so an analyst can see them, but they
are not used as conditions.
"""

from __future__ import annotations

import os
import re

from .analyze import Report

MAX_STRINGS = 12


def _escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t")


def _rule_name(path: str) -> str:
    base = re.sub(r"[^A-Za-z0-9_]", "_", os.path.basename(path))
    if not base or base[0].isdigit():
        base = "s_" + base
    return f"pandora_{base}"


def generate(report: Report, min_score: float = 6.0) -> str:
    static = [s for s in report.of_kind("static") if s.score >= min_score and len(s.value) >= 6]
    static = static[:MAX_STRINGS]
    hidden = report.of_kind("stack", "tight", "decoded", "xor")[:8]

    magic = {"elf": "uint32(0) == 0x464c457f", "pe": "uint16(0) == 0x5a4d"}.get(report.fmt)
    lines = [f"rule {_rule_name(report.path)}", "{", "    meta:"]
    lines.append('        generator = "pandora"')
    lines.append(f'        source = "{_escape(os.path.basename(report.path))}"')
    for i, h in enumerate(hidden):
        lines.append(f'        hidden_{i} = "{_escape(h.value[:120])}"  // {h.kind}')
    if static:
        lines.append("    strings:")
        for i, s in enumerate(static):
            mod = "wide" if s.encoding == "utf-16le" else "ascii"
            lines.append(f'        $s{i} = "{_escape(s.value[:200])}" {mod}')
    lines.append("    condition:")
    cond = []
    if magic:
        cond.append(magic)
    if static:
        need = max(1, min(len(static), (len(static) + 1) // 2))
        cond.append(f"{need} of ($s*)")
    lines.append("        " + (" and ".join(cond) if cond else "false"))
    lines.append("}")
    return "\n".join(lines) + "\n"
