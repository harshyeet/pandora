"""Build the test corpus.

Each sample is a small C program that hides strings with one technique. The
secrets are encrypted here, at build time, so the plaintext never appears in
the compiled binary. That lets the tests assert two things: the secret is
absent from static strings, and pandora recovers it with the expected pass.

Run directly to build into ./tests/bin:  python tests/samples.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

# ------------------------------------------------------------------ secrets

ROLLING_SECRETS = {
    "url": "http://update.evil-cdn.net/gate.php",
    "runkey": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "fmt": "beacon interval %d ms",
    "lock": "/tmp/.cache/x11-lock",  # only decoded on a branch the emulator does not take
}
STACK_SECRETS = {
    "ps": "powershell -nop -w hidden",
    "drop": "C:\\Users\\Public\\svc.exe",
}
TIGHT_SECRET = "185.220.101.47:4444"
TIGHT_KEY = 0x5A
XOR_SECRET = "http://198.51.100.23/payload.bin"
XOR_KEY = 0x41
PE_SECRET = "\\\\.\\pipe\\pandora_test"
PE_KEY = 0x37
WIDE_SECRET = "HKCU\\Software\\pandora\\cfg"
PLAIN_STRINGS = ["usage: plain <file>", "could not open %s"]


def rolling(data: bytes, key: int) -> bytes:
    out = bytearray()
    for b in data:
        out.append(b ^ key)
        key = (key * 31 + 17) & 0xFF
    return bytes(out)


def carray(data: bytes) -> str:
    return "{" + ", ".join(f"0x{b:02x}" for b in data) + "}"


def cchar(c: str) -> str:
    return {"\\": "'\\\\'", "'": "'\\''"}.get(c, f"'{c}'")


# ------------------------------------------------------------------ sources


def src_rolling() -> str:
    blobs = []
    for name, value in ROLLING_SECRETS.items():
        blobs.append(f"static const unsigned char enc_{name}[] = {carray(rolling(value.encode(), 0xA7))};")
    return """
#include <stdio.h>
#include <stdlib.h>

%s

/* rolling-key XOR into a fresh heap buffer */
__attribute__((noinline)) char *decode(const unsigned char *in, size_t n)
{
    char *out = malloc(n + 1);
    unsigned char k = 0xA7;
    for (size_t i = 0; i < n; i++) {
        out[i] = (char)(in[i] ^ k);
        k = (unsigned char)(k * 31 + 17);
    }
    out[n] = 0;
    return out;
}

int main(int argc, char **argv)
{
    char *url = decode(enc_url, sizeof enc_url);
    char *key = decode(enc_runkey, sizeof enc_runkey);
    printf(decode(enc_fmt, sizeof enc_fmt), 3000);
    puts(url);
    puts(key);
    if (argc > 5) {
        puts(decode(enc_lock, sizeof enc_lock));
    }
    return 0;
}
""" % "\n".join(blobs)


def src_stack() -> str:
    def build(var: str, s: str) -> str:
        lines = [f"    volatile char {var}[{len(s) + 1}];"]
        lines += [f"    {var}[{i}] = {cchar(c)};" for i, c in enumerate(s)]
        lines.append(f"    {var}[{len(s)}] = 0;")
        return "\n".join(lines)

    enc = bytes(b ^ TIGHT_KEY for b in TIGHT_SECRET.encode())
    tight = [f"    volatile unsigned char t[{len(enc) + 1}];"]
    tight += [f"    t[{i}] = 0x{b:02x};" for i, b in enumerate(enc)]
    tight.append(f"    t[{len(enc)}] = 0;")
    return """
#include <stdio.h>

__attribute__((noinline)) void run_cmd(void)
{
%s
    puts((const char *)ps);
}

__attribute__((noinline)) void drop_path(void)
{
%s
    puts((const char *)drop);
}

__attribute__((noinline)) void connect_back(void)
{
%s
    for (int i = 0; i < %d; i++)
        t[i] ^= 0x%02x;
    puts((const char *)t);
}

int main(void)
{
    run_cmd();
    drop_path();
    connect_back();
    return 0;
}
""" % (build("ps", STACK_SECRETS["ps"]), build("drop", STACK_SECRETS["drop"]), "\n".join(tight), len(enc), TIGHT_KEY)


def src_xordata() -> str:
    enc = bytes(b ^ XOR_KEY for b in XOR_SECRET.encode())
    return """
#include <stdio.h>

/* single-byte XOR blob; decoded through an opaque function pointer so the
   decoder is not reachable by direct call analysis */
unsigned char cfg[] = %s;
static void (*volatile hook)(unsigned char *, int);

static void undo(unsigned char *p, int n) { for (int i = 0; i < n; i++) p[i] ^= 0x%02x; }

int main(void)
{
    hook = undo;
    hook(cfg, sizeof cfg);
    fwrite(cfg, 1, sizeof cfg, stdout);
    return 0;
}
""" % (carray(enc), XOR_KEY)


def src_plain() -> str:
    return """
#include <stdio.h>
int main(int argc, char **argv)
{
    if (argc < 2) { puts("%s"); return 1; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { printf("%s\\n", argv[1]); return 1; }
    fclose(f);
    return 0;
}
""" % tuple(PLAIN_STRINGS)


def src_pe() -> str:
    enc = bytes(b ^ PE_KEY for b in PE_SECRET.encode())
    wide = WIDE_SECRET.encode("utf-16le")
    wenc = rolling(wide, 0x21)
    return """
/* freestanding PE: no CRT, no imports */
static const unsigned char enc_pipe[] = %s;
static const unsigned char enc_wide[] = %s;
static char pipe_name[64];
static unsigned short wide_buf[64];
volatile void *sink;

__attribute__((noinline)) void xor_decode(char *dst, const unsigned char *src, int n, unsigned char key)
{
    for (int i = 0; i < n; i++)
        dst[i] = (char)(src[i] ^ key);
    dst[n] = 0;
}

__attribute__((noinline)) void roll_decode(unsigned char *dst, const unsigned char *src, int n)
{
    unsigned char k = 0x21;
    for (int i = 0; i < n; i++) {
        dst[i] = src[i] ^ k;
        k = (unsigned char)(k * 31 + 17);
    }
}

int start(void)
{
    xor_decode(pipe_name, enc_pipe, sizeof enc_pipe, 0x%02x);
    roll_decode((unsigned char *)wide_buf, enc_wide, sizeof enc_wide);
    sink = pipe_name;
    sink = wide_buf;
    return 0;
}
""" % (carray(enc), carray(wenc), PE_KEY)


# ------------------------------------------------------------------ build

ELF_SAMPLES = {"rolling": src_rolling, "stack": src_stack, "xordata": src_xordata, "plain": src_plain}
OPT_LEVELS = ("-O0", "-O2")


def build(outdir: str) -> dict[str, str]:
    """Compile every sample; returns {name: path}. Missing toolchains are skipped."""
    os.makedirs(outdir, exist_ok=True)
    built: dict[str, str] = {}
    cc = shutil.which("gcc") or shutil.which("cc")
    if cc:
        for name, fn in ELF_SAMPLES.items():
            src = os.path.join(outdir, f"{name}.c")
            with open(src, "w") as fh:
                fh.write(fn())
            for opt in OPT_LEVELS:
                out = os.path.join(outdir, f"{name}{opt}")
                subprocess.run([cc, opt, "-w", "-fno-inline-small-functions", src, "-o", out], check=True)
                built[f"{name}{opt}"] = out
    clang = shutil.which("clang")
    if clang and shutil.which("lld-link"):
        src = os.path.join(outdir, "pe.c")
        with open(src, "w") as fh:
            fh.write(src_pe())
        for opt in OPT_LEVELS:
            out = os.path.join(outdir, f"pe{opt}.exe")
            r = subprocess.run(
                [clang, "--target=x86_64-pc-windows-msvc", opt, "-fno-builtin", "-nostdlib",
                 "-fuse-ld=lld", "-Wl,/entry:start", "-Wl,/subsystem:console", src, "-o", out],
                capture_output=True,
            )
            if r.returncode == 0:
                built[f"pe{opt}"] = out
    return built


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "bin")
    for name, path in build(out).items():
        print(f"{name:12} {path}")
