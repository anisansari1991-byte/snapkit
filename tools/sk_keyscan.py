#!/usr/bin/env python3
# SnapKit build step (Developed by Anis Ansari): sec fix 4 (security audit 2026-12-15, H4).
#   sk_keyscan.py release <exe...>   fail (exit 1) if any exe carries a TEST public key (hex as ASCII or UTF-16, or the raw
#                                    64 bytes), any TEST private-key file marker, or the "TEST BUILD" marker
#   sk_keyscan.py test <engine.exe>  fail (exit 1) unless the engine carries the "TEST BUILD" marker (UTF-16)
# The TEST public keys are read from src/sk_build.h (SK_TEST_*_PUBKEY_HEX), so this list never goes stale.
import os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def test_keys():
    h = open(os.path.join(ROOT, "src", "sk_build.h"), encoding="utf-8").read()
    keys = dict(re.findall(r'#define (SK_TEST_\w+_PUBKEY_HEX)\s+"([0-9a-fA-F]{128})"', h))
    if len(keys) < 4: sys.exit("sk_keyscan: could not read the 4 TEST public keys from src/sk_build.h")
    return keys
def needles():
    out = []
    for name, hx in test_keys().items():
        for v in (hx.lower(), hx.upper()):
            out.append((name + " (ASCII hex)", v.encode("ascii")))
            out.append((name + " (UTF-16 hex)", v.encode("utf-16-le")))
        out.append((name + " (raw bytes)", bytes.fromhex(hx)))
    for m in ("SKLIC-P256-PRIVATE", "SKRESET-P256-PRIVATE"):
        out.append(("private key file marker " + m, m.encode("ascii")))
    out.append(('"TEST BUILD" marker', "TEST BUILD".encode("utf-16-le")))
    out.append(('"TEST BUILD" marker (ASCII)', b"TEST BUILD"))
    return out
def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("release", "test"): sys.exit(__doc__ or "usage: sk_keyscan.py release|test <exe...>")
    mode, files = sys.argv[1], sys.argv[2:]
    bad = 0
    if mode == "release":
        n = needles()
        for f in files:
            data = open(f, "rb").read()
            hits = [what for what, b in n if b in data]
            for w in hits: print(f"RELEASE KEY CHECK FAIL: {os.path.basename(f)} contains {w}")
            bad += len(hits)
        print(f"release key scan: {len(files)} file(s), {bad} problem(s)")
    else:
        for f in files:
            if "TEST BUILD".encode("utf-16-le") not in open(f, "rb").read():
                print(f"TEST BUILD CHECK FAIL: {os.path.basename(f)} has no TEST BUILD marker"); bad += 1
        print(f"test build marker: {len(files)} file(s), {bad} problem(s)")
    sys.exit(1 if bad else 0)
if __name__ == "__main__": main()
