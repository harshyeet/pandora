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
    return f"strand_{base}"
