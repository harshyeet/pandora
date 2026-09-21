# Pandora

**Recover the strings malware tries to hide.** Pandora (`pandora`) takes an x86/x64 ELF
or PE binary (or raw shellcode) and pulls out the strings that a plain
`strings` run misses: strings decoded at runtime, assembled byte by byte on
the stack, decrypted in place, or XOR-encoded in a data section. Every result
is tagged and ranked, so the C2 URL comes first and the compiler noise comes last.

It works the way [FLARE FLOSS](https://github.com/mandiant/flare-floss) does,
using disassembly heuristics plus CPU emulation, and is written from scratch
in about 2,000 lines of Python on [Unicorn](https://www.unicorn-engine.org/)
and [Capstone](https://www.capstone-engine.org/).

```
$ pandora tests/bin/rolling-O2
pandora · tests/bin/rolling-O2
ELF 64-bit · 9 functions · static 0.00s, disasm 0.00s, decoded 0.01s

DECODER CANDIDATES
  0x0000401200  decode                       score   6.5  xrefs 4

DECODED STRINGS (4)  recovered by emulating decoding routines
   17.9  http://update.evil-cdn.net/gate.php [url,domain]  call 0x401072 → 0x401200
   14.8  Software\Microsoft\Windows\CurrentVersion\Run [registry]  call 0x401086 → 0x401200
   11.4  /tmp/.cache/x11-lock [unixpath]  call 0x4010d6 → 0x401200
    9.4  beacon interval %d ms [format]  call 0x40109a → 0x401200

STATIC STRINGS (83)  plain strings in the file, ranked
    4.9  deregister_tm_clones  off 0x349d
    ...
```

None of those four strings exists anywhere in the file. Each one is encrypted
with a rolling XOR key and decoded into a heap buffer at runtime.
`/tmp/.cache/x11-lock` is only decoded on a branch that never runs without
special arguments, and `pandora` recovers it anyway (see
[call-site emulation](#3-decoded-strings)).

```
$ pandora tests/bin/stack-O0 --only stack
TIGHT STRINGS (1)  built on the stack and decoded in place
   11.6  185.220.101.47:4444 [ipv4]  in 0x401285

STACK STRINGS (2)  assembled byte by byte in a stack frame
   13.9  C:\Users\Public\svc.exe [winpath,exe]  in 0x4011eb
   12.3  powershell -nop -w hidden [command]  in 0x401149
```

## Install

```sh
git clone <this repo> && cd pandora
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
```

Python 3.10+. Dependencies: `unicorn`, `capstone`, `pefile`, `pyelftools`.

## Usage

```sh
pandora sample.exe                      # full report
pandora sample.exe --json > out.json    # machine-readable
pandora sample.exe --yara sample.yar    # also emit a starter YARA rule
pandora sample.bin --raw 32             # raw 32-bit shellcode
pandora sample --only decoded,stack     # pick passes: static,stack,decoded,xor
pandora sample --all-functions -v       # emulate everything, show progress
```

| flag | meaning |
|---|---|
| `-n / --min-len` | minimum string length (default 4) |
| `--top N`, `--all` | how many static strings to print |
| `--min-score S` | hide strings ranked below `S` |
| `--max-insns N` | instruction budget per emulation run (default 200k) |
| `--decoders N` | how many decoder candidates to emulate (default 25) |

## How it works

```
                ┌──────────────┐
  binary ──────▶│ loader       │  ELF / PE / raw → segments, sections, symbols,
                └──────┬───────┘  import slots, relocation patches
                       │
        ┌──────────────┼──────────────────────┬────────────────────┐
        ▼              ▼                      ▼                    ▼
  ┌───────────┐  ┌──────────────┐     ┌──────────────┐     ┌─────────────┐
  │ static    │  │ disassembly  │     │              │     │ XOR brute   │
  │ ASCII +   │  │ functions,   │────▶│  emulator    │     │ force over  │
  │ UTF-16LE  │  │ xrefs,       │     │  (Unicorn)   │     │ data        │
  └─────┬─────┘  │ features     │     └──┬────────┬──┘     │ sections    │
        │        └──────────────┘        │        │        └──────┬──────┘
        │                         stack/tight   decoded           │
        │                          strings      strings           │
        └──────────────┬─────────────┴──────────┴─────────────────┘
                       ▼
                ┌──────────────┐
                │ tag + rank   │──▶ text report / JSON / YARA
                └──────────────┘
```

### 1. Loader (`binary.py`)

Builds a uniform memory model from ELF (`pyelftools`), PE (`pefile`) or raw
bytes. PIE executables are rebased to `0x400000` and their
`R_*_RELATIVE` relocations applied, so pointer tables in `.data` point at the
right strings during emulation. `GLOB_DAT`/`JUMP_SLOT` relocations and the PE
import table give the address of every import slot.

### 2. Stack strings and tight strings (`stackstrings.py`)

Compilers turn `char s[] = {'c','m','d',0}` into a run of
`mov byte [rbp-0x1c], 0x63` instructions, or into `movabs rax, imm64` at
`-O2`, so the string never appears contiguously in the file.

* **Candidate selection:** functions are scored by how many printable bytes
  they store as immediates into their frame (`rbp`/`rsp`-relative) or load
  into 32/64-bit registers.
* **Recovery:** each candidate is emulated. Every time it calls out (an import,
  or another function, which is skipped), the live stack frame is snapshotted
  and scanned, once more after it returns. Identical snapshots, such as a loop
  calling `puts`, are de-duplicated by hash.
* **Stack vs tight:** a recovered string whose characters are covered by the
  function's own immediates is a *stack string*. One that isn't was decoded
  after being built, which makes it a *tight string*.

### 3. Decoded strings (`decoders.py`)

**Finding decoders.** Every function gets a decoder score from its loop
bodies (code between a backward jump and its target): XOR with two different
operands (`xor eax, eax` is a zeroing idiom, not crypto), shifts and rotates,
8-bit arithmetic, and byte or vector stores to memory. A routine called from
many places scores higher, and one that calls a lot of other functions scores
lower.

**Running decoders: caller emulation.** For each decoder, every function that
calls it is emulated from its start. Calls to anything else are skipped, but
calls to the decoder are stepped into. While the decoder runs, every memory
write outside its own stack frame is recorded. When execution reaches the
return address, the written ranges are read back and scanned. Each string is
attributed to the exact call site that produced it.

**Running decoders: call-site emulation.** Some call sites sit on branches the
emulated path never took (`if (argc > 5) decode(...)`). For those, emulation
restarts a few instructions before the `call`, walking back until it hits the
previous branch or call. That is usually enough to set up the arguments
(`lea rdi, [blob]; mov esi, len; call decode`) without needing the path
condition.

**Rejecting non-decoders.** Hash functions, ciphers and compressors also loop
over bytes with XOR and shifts. The difference is what they *write*: a string
decoder writes text, a cipher writes noise. `pandora` measures the printable
ratio of everything a single invocation wrote, and discards the whole
invocation if it is mostly noise. On `/usr/bin/ssh` this removes dozens of
junk "strings" from crypto routines and leaves no false positives.

### 4. XOR brute force (`xorscan.py`)

Emulation only finds strings whose decoder it can run. As a cheap
complementary pass, each non-executable section is XORed with every key from
1 to 255. Two details matter:

* **NUL bytes are left alone.** XORing padding would glue a run of the key
  byte onto every string (`AAAAAAAAhttp://…`) and break both the regexes and
  the junk filter. Leaving NULs in place also keeps UTF-16 decodable.
* **Only strong IOCs are kept** (URLs, IPs, registry keys, paths, pipes,
  commands), and only if the original bytes did not already carry the same IOC.
  Plaintext XORed with `0x20` is just a case-swapped copy of itself.

### 5. Ranking (`rank.py`)

Each string gets a score built from IOC tags (URL, IPv4, e-mail, registry,
Windows and Unix paths, named pipes and mutexes, user agents, shell commands,
crypto terms, GUIDs, base64, Win32 API names) plus a text-quality estimate
(character classes, English bigrams, vowel ratio, entropy). Strings recovered
by emulation get a bonus, while linker metadata (`puts@GLIBC_2.2.5`,
`.dynstr`, `ld-linux`) and repetitive junk are pushed to the bottom.

## The emulator, and three bugs worth knowing about

`emulator.py` is the core. Some design choices:

* **Imports become Python.** Every GOT/IAT slot is rewritten to point at a
  *thunk*, a single `ret` (or `ret N` for 32-bit stdcall) in a reserved
  region. A code hook on that region runs a small Python implementation of
  `malloc`, `memcpy`, `strlen`, `HeapAlloc`, `VirtualAlloc` and others. One
  mechanism covers `call [iat]`, PLT stubs, `mov rax, [got]; call rax` and
  tail jumps.
* **Skipping is a fake `ret`.** Internal calls the current run doesn't care
  about are skipped by popping the return address and setting `rax = 0` from
  a block hook on the function's first block.
* **A mapped zero page.** Functions emulated in isolation get garbage
  pointer arguments. Mapping the first 64 KiB as zeroes means `*arg` reads 0
  instead of ending the run.
* **Cheap resets.** Between runs only writable sections, the top of the
  stack, the used part of the heap and the zero page are restored.

Three problems came up while building it:

1. **Translation-cache hooks.** Unicorn decides which hooks apply to a block
   when it *translates* that block, and it caches translations between
   `emu_start` calls. A hook added after code was already translated never
   fires. For example, a hook at a decoder's return address, added before
   the second caller ran, silently missed the return because that block was
   cached from the first run, so its decoded strings vanished. Hooks are now
   only ever added, never removed, and the cache is flushed whenever one is
   added (`ctl_flush_tb`).
2. **Global hooks are slow.** The first version used one global block hook
   and one global write hook, which meant a Python callback for about 1M blocks
   and 1.7M writes on `ssh`. Registering block hooks *per function start* lets
   Unicorn compile them only into the blocks that matter, and the write hook
   is now installed only once a decoder run needs it.
3. **Capstone detail mode** dominated disassembly. Computing features from
   `disasm_lite` output by parsing operand strings cut that stage from 7s
   to 1.1s.

Together, these brought `/usr/bin/ssh` (stripped, PIE, 1 MB, 564 functions)
from 47s to 24s.

## Test corpus

`tests/samples.py` generates C programs that each hide strings with a different
technique. The secrets are encrypted *by the generator*, so the plaintext
never appears in the binaries. Each sample is compiled at `-O0` and `-O2`
(and as a freestanding PE via `clang` + `lld-link` when available):

| sample | technique | recovered by |
|---|---|---|
| `rolling` | rolling-key XOR into `malloc`'d buffers, one call on a dead branch | `decoded` |
| `stack` | strings built char by char; IP built XOR-encrypted then decoded in place | `stack`, `tight` |
| `xordata` | single-byte XOR blob decoded through an opaque function pointer | `xor` |
| `pe` | PE32+, XOR into `.bss`, rolling XOR producing UTF-16 | `decoded` |
| `plain` | control: nothing hidden, must produce no hidden-string hits | none |

Every test asserts both directions: the secret is **absent** from static
strings, so the sample really hides it, and it is **recovered** by the
expected pass.

```sh
pytest -q          # 50 tests, ~2s; builds the corpus into a temp dir
python tests/samples.py   # build the corpus into tests/bin to play with it
```

No real malware is needed or included.

## Limitations

* x86 and x86-64 only.
* Decoder arguments are recovered from the calling function or the few
  instructions before the call. Arguments computed several frames up, or
  passed through globals set elsewhere, will be missed.
* Branches follow whatever the zeroed initial state implies. There is no path
  exploration or symbolic execution.
* Decoders reached only through function pointers or vtables have no direct
  xrefs and are not run (the XOR pass still catches simple cases).
* Self-modifying code and packed binaries need unpacking first.
* 32-bit stdcall cleanup is only known for the APIs listed in `apis.py`.

## License

MIT
