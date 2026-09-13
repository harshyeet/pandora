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
