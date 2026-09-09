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
