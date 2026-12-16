#!/bin/bash
# sec fix 8 (H7): builds the small NTFS test images in tests/fixtures/ntfs/ (committed, gzip). Developer tool, NOT run on CI.
# Needs Linux + ntfs-3g (mkntfs, ntfs-3g FUSE mount) + root. Developed by Anis Ansari - anis.ansari1991@gmail.com
#   base.img   normal volume: resident + non-resident + fragmented files, nested folders, a path longer than 260
#              characters, a 255-character name - single-file restore / restore-deleted / datashift must still work
#   names.img  hostile names that Linux allows but Windows does not: "..\..\Windows\x", "C:\x", "name:stream", "CON",
#              "con.txt", "LPT1", "NUL .txt", "trail.", "space ", "a\b" in a folder, "x*y", "q?", a newline name, a folder
#              "..\evil" with a file inside, plus ".." and "." made by patching two placeholder names - and good files
#              next to them that must still come back
# Every image: 8 MiB, 512-byte sectors, 4 KiB clusters, 1 KiB MFT records. The crafted structure images are made from
# base.img at test time by tests/unit/ntfs_mut.py (Linux harness and the Windows test both use it).
set -e
cd "$(dirname "$0")/../fixtures/ntfs"
M=$(mktemp -d)
mk() { rm -f "$1"; truncate -s 8M "$1"; mkntfs -F -q -Q -s 512 -c 4096 -L SKTEST "$1" >/dev/null; ntfs-3g "$1" "$M"; }
um() { sync; umount "$M"; }

mk base.img
mkdir -p "$M/Users/anis/Documents/Reports" "$M/Users/anis/Desktop" "$M/data/deep"
printf 'hello from the snapshot\r\n' > "$M/Users/anis/Documents/hello.txt"                 # resident
python3 -c "import sys; sys.stdout.buffer.write(bytes((i*7+3)&255 for i in range(300000)))" > "$M/Users/anis/Documents/Reports/big.bin"
for i in $(seq 1 40); do printf 'filler %03d\n' $i > "$M/data/f$i.txt"; head -c 20000 /dev/zero > "$M/data/z$i.bin"; done
python3 -c "import sys; sys.stdout.buffer.write(bytes((i*13+1)&255 for i in range(200000)))" > "$M/data/frag.bin"   # fragmented between the z files
for i in $(seq 1 40); do rm -f "$M/data/z$i.bin"; done
python3 -c "import sys; sys.stdout.buffer.write(bytes((i*13+1)&255 for i in range(200000)))" > "$M/data/frag2.bin"
D="$M/data/deep"; for i in $(seq 1 6); do D="$D/folder_with_a_rather_long_name_number_$i"; mkdir "$D"; done
printf 'deep file\r\n' > "$D/deep.txt"
printf 'long name\r\n' > "$M/data/$(python3 -c "print('L'*251 + '.txt')")"
printf 'desktop note\r\n' > "$M/Users/anis/Desktop/note.txt"
um

mk names.img
printf 'good file\r\n' > "$M/good.txt"
mkdir -p "$M/folder"; printf 'inner\r\n' > "$M/folder/inner.txt"
for n in '..\..\Windows\x' 'C:\x' 'name:stream' 'CON' 'con.txt' 'LPT1' 'NUL .txt' 'trail.' 'space ' 'x*y' 'q?' 'COM1.log'; do
  printf 'EVIL %s\r\n' "$n" > "$M/$n"
done
printf 'EVIL newline\r\n' > "$M/line
break"
printf 'EVIL\r\n' > "$M/folder/a\\b"
mkdir "$M/..\\evil"; printf 'EVIL in folder\r\n' > "$M/..\\evil/inside.txt"
printf 'EVIL dotdot\r\n' > "$M/QQ"                 # patched to ".."
printf 'EVIL dot\r\n' > "$M/Q"                     # patched to "."
mkdir -p "$M/Users/anis/Documents"; printf 'user doc\r\n' > "$M/Users/anis/Documents/doc.txt"
printf 'EVIL user\r\n' > "$M/Users/anis/Documents/..\\..\\..\\Windows\\planted.dll"
um
# patch the $FILE_NAME of QQ -> "..", Q -> "." (the directory index keeps the old names; SnapKit reads the MFT only)
python3 - <<'PY'
import struct
f = open('names.img', 'r+b'); d = bytearray(f.read())
bps = struct.unpack_from('<H', d, 11)[0]; spc = d[13]; bpc = bps * spc
mft = struct.unpack_from('<Q', d, 0x30)[0] * bpc
def fix(off, rs, undo):
    uo, uc = struct.unpack_from('<HH', d, off + 4)
    usn = d[off + uo: off + uo + 2]
    for i in range(1, uc):
        e = off + i * 512 - 2
        if undo: d[e:e + 2] = d[off + uo + i * 2: off + uo + i * 2 + 2]
        else: d[off + uo + i * 2: off + uo + i * 2 + 2] = d[e:e + 2]; d[e:e + 2] = usn
for r in range(4096):
    off = mft + r * 1024
    if off + 1024 > len(d): break
    if d[off:off + 4] != b'FILE': continue
    fix(off, 1024, True)
    a = off + struct.unpack_from('<H', d, off + 0x14)[0]
    while struct.unpack_from('<I', d, a)[0] != 0xFFFFFFFF:
        t, ln = struct.unpack_from('<II', d, a)
        if t == 0x30:
            v = a + struct.unpack_from('<H', d, a + 0x14)[0]
            nl = d[v + 0x40]; name = d[v + 0x42: v + 0x42 + nl * 2].decode('utf-16le')
            if name in ('QQ', 'Q'):
                d[v + 0x42: v + 0x42 + nl * 2] = ('..' if name == 'QQ' else '.').encode('utf-16le')
                print('patched', name, 'in record', r)
        a += ln
    fix(off, 1024, False)
f.seek(0); f.write(d); f.close()
PY
rmdir "$M"
for f in base.img names.img; do gzip -9 -n -f "$f"; done
ls -l
