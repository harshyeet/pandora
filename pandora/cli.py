"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import logging
import sys

from . import __version__
from .analyze import ALL_MODES, Options, analyze
from .binary import UnsupportedBinary
from .report import render
from .yara import generate


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pandora",
        description="Recover obfuscated strings from x86/x64 ELF and PE binaries: "
        "static, stack, tight and decoded strings, plus XOR-hidden IOCs.",
    )
    p.add_argument("file", help="binary to analyse")
    p.add_argument("-n", "--min-len", type=int, default=4, help="minimum string length (default 4)")
    p.add_argument(
        "--only",
        default=",".join(ALL_MODES),
        help=f"comma-separated passes to run (default: {','.join(ALL_MODES)})",
    )
    p.add_argument("--json", action="store_true", help="write machine-readable JSON")
    p.add_argument("--yara", metavar="PATH", help="also write a starter YARA rule to PATH")
    p.add_argument("--top", type=int, default=40, help="static strings to show (default 40)")
    p.add_argument("--all", action="store_true", help="show every static string")
    p.add_argument("--min-score", type=float, default=0.0, help="hide strings scoring below this")
    p.add_argument("--all-functions", action="store_true",
                   help="emulate every function for stack strings, not just candidates")
    p.add_argument("--max-insns", type=int, default=200_000, help="instruction budget per emulation run")
    p.add_argument("--decoders", type=int, default=25, help="max decoder candidates to emulate")
    p.add_argument("--raw", type=int, choices=(32, 64), help="treat input as raw shellcode of this width")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-v", "--verbose", action="count", default=0)
    p.add_argument("--version", action="version", version=f"pandora {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.WARNING - 10 * min(args.verbose, 2),
        format="%(levelname)s %(name)s: %(message)s",
    )
    modes = tuple(m.strip() for m in args.only.split(",") if m.strip())
    bad = [m for m in modes if m not in ALL_MODES]
    if bad:
        print(f"pandora: unknown pass(es): {', '.join(bad)}", file=sys.stderr)
        return 2
    opts = Options(
        min_len=args.min_len,
        modes=modes,
        max_insns=args.max_insns,
        all_functions=args.all_functions,
        decoder_limit=args.decoders,
        raw_arch=args.raw,
    )
    try:
        report = analyze(args.file, opts)
    except (OSError, UnsupportedBinary) as e:
        print(f"pandora: {e}", file=sys.stderr)
        return 1

    if args.min_score:
        report.strings = [s for s in report.strings if s.score >= args.min_score]
    if args.yara:
        with open(args.yara, "w") as fh:
            fh.write(generate(report))
    if args.json:
        json.dump(report.to_dict(), sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(render(report, top=args.top, show_all=args.all,
                                color=False if args.no_color else None))
    return 0


if __name__ == "__main__":
    sys.exit(main())
