#!/usr/bin/env python3
# SnapKit build step (Developed by Anis Ansari): stamps the engine's own SHA-256 into its 48-byte self-check slot.
# The engine (snapkit.cpp licSelfCheck) recomputes the same hash at run time and stops licensed work when the file was changed.
# Hash = file up to the Authenticode certificate table, with the PE checksum, the certificate directory entry and the 32-byte
# hash field zeroed - so signing the release afterwards (signtool) keeps the stamp valid. Run it BEFORE signing.
import hashlib, struct, sys
MARK = b"SKSELFHASH-V1\0\0\0"
def stamp(path):
    f = bytearray(open(path, "rb").read())
    n = f.count(MARK + b"\0" * 32)
    if n != 1: sys.exit(f"{path}: expected exactly one empty self-check slot, found {n}")
    at = f.find(MARK + b"\0" * 32)
    pe = struct.unpack_from("<I", f, 0x3C)[0]
    assert f[pe:pe + 4] == b"PE\0\0", "not a PE file"
    opt = pe + 24
    magic = struct.unpack_from("<H", f, opt)[0]
    sec = opt + (112 if magic == 0x20B else 96) + 4 * 8
    cert = struct.unpack_from("<I", f, sec)[0]
    end = cert if cert and cert <= len(f) else len(f)
    g = bytearray(f)
    g[opt + 64:opt + 68] = b"\0" * 4
    g[sec:sec + 8] = b"\0" * 8
    h = hashlib.sha256(bytes(g[:end])).digest()
    f[at + 16:at + 48] = h
    open(path, "wb").write(f)
    print(f"stamped {path}: {h.hex()[:16]}...")
for p in sys.argv[1:]: stamp(p)
