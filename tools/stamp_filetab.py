#!/usr/bin/env python3
# SnapKit build step (Developed by Anis Ansari): writes the FILE TABLE into both engines (self-repair, 2026-12-24).
# Slot in the engine (snapkit.cpp g_fileTab): marker "SKFILETAB-V1" (16 bytes) | build id (16 random bytes, the same in
# both engines of one build) | count (uint32) | 12 reserved | up to 16 x { name, 32 bytes ASCII zero padded | hash 32 }.
# hash = SHA-256 of a program (.exe) up to its Authenticode certificate table with the PE checksum and the certificate
# directory entry zeroed (code signing later keeps it valid), or of the whole file for anything else (scripts).
# Run BEFORE tools/stamp_selfhash.py: the engine's own build stamp then covers this table too.
# usage: stamp_filetab.py <build-id-hex32> <engine.exe>... -- <name>=<file>...
import hashlib, struct, sys
MARK = b"SKFILETAB-V1\0\0\0\0"
HEAD, ENTRY, MAXN = 48, 64, 16
def pe_hash(b):
    b = bytearray(b)
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    assert b[pe:pe + 4] == b"PE\0\0", "not a PE file"
    opt = pe + 24
    magic = struct.unpack_from("<H", b, opt)[0]
    sec = opt + (112 if magic == 0x20B else 96) + 4 * 8
    cert = struct.unpack_from("<I", b, sec)[0]
    end = cert if cert and cert <= len(b) else len(b)
    b[opt + 64:opt + 68] = b"\0" * 4
    b[sec:sec + 8] = b"\0" * 8
    return hashlib.sha256(bytes(b[:end])).digest()
def content_hash(name, path):
    b = open(path, "rb").read()
    return pe_hash(b) if name.lower().endswith(".exe") else hashlib.sha256(b).digest()
a = sys.argv[1:]
build = bytes.fromhex(a[0]); assert len(build) == 16
sep = a.index("--"); engines = a[1:sep]; files = a[sep + 1:]
assert 0 < len(files) <= MAXN
# New 4 real PC fix: the window app carries the same build id (slot "SKGUIBUILD-V1" in gui.cpp, read from memory), so a
# window app whose file a virus changed still picks the sealed engine of its own build. Written BEFORE its hash is taken.
GUIMARK = b"SKGUIBUILD-V1\0\0\0"
done = set()
for nf in files:
    name, path = nf.split("=", 1)
    if not name.lower().endswith(".exe") or path in done: continue
    done.add(path)
    g = bytearray(open(path, "rb").read())
    n = g.count(GUIMARK + b"\0" * 16)
    if n == 0: continue
    if n != 1: sys.exit(f"{path}: expected exactly one empty window app build id slot, found {n}")
    at = g.find(GUIMARK + b"\0" * 16)
    g[at + 16:at + 32] = build
    open(path, "wb").write(g)
    print(f"build id in {path}: {build.hex()[:8]}...")
tab = bytearray(HEAD + ENTRY * MAXN)
tab[0:16] = MARK; tab[16:32] = build; struct.pack_into("<I", tab, 32, len(files))
for i, nf in enumerate(files):
    name, path = nf.split("=", 1)
    nb = name.encode("ascii"); assert 0 < len(nb) < 32
    o = HEAD + i * ENTRY
    tab[o:o + len(nb)] = nb
    tab[o + 32:o + 64] = content_hash(name, path)
for e in engines:
    f = bytearray(open(e, "rb").read())
    empty = MARK + b"\0" * (len(tab) - 16)
    n = f.count(empty)
    if n != 1: sys.exit(f"{e}: expected exactly one empty file table slot, found {n}")
    at = f.find(empty)
    f[at:at + len(tab)] = tab
    open(e, "wb").write(f)
    print(f"file table in {e}: build {build.hex()[:8]}..., {len(files)} files")
